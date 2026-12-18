"""
Shared scenario simulator for the demo, the web dashboard and the evaluation.

Builds the ambulance fleet (ADL + baselines), replays a week of hourly
history so the Reputation factor has something to learn from, and defines
the TAF evaluation scenarios: legitimate, degraded, cloned and compromised
devices, plus forged, expired, revoked and unknown ones.

All data is synthetic.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .cert_factor import CertificateValidator
from .engine import DeviceClaim, TrustEngine
from .health_factor import HealthReport
from .registry import DeviceRegistry
from .telemetry import generate_stream, profile_for

ROOT = Path(__file__).resolve().parent.parent
PKI = ROOT / "pki" / "out"
AMBULANCE = "AMB-CMB-07"

# The genuine devices that will be added to the Authorised Device List.
#  device_id   type                 MAC                  hardware ID
FLEET = [
    ("ECG-01",  "ECG monitor",       "02:1a:7c:00:00:01", "HWID-ECG-7731"),
    ("SPO2-02", "Pulse oximeter",    "02:1a:7c:00:00:02", "HWID-SPO-2214"),
    ("BP-03",   "NIBP cuff",         "02:1a:7c:00:00:03", "HWID-NBP-9902"),
    ("HR-04",   "Heart-rate sensor", "02:1a:7c:00:00:04", "HWID-HRS-4410"),
    ("RR-05",   "Resp. rate sensor", "02:1a:7c:00:00:05", "HWID-RRS-5521"),
]
FLEET_BY_ID = {d[0]: d for d in FLEET}

# Three made-up device states, from perfect to nearly dead.
#                 battery %, sensor error rate, firmware, seconds since heartbeat
HEALTHY = HealthReport(85, 0.00, "2.3.0", 5)
DEGRADED = HealthReport(25, 0.05, "2.0.4", 60)
FAILING = HealthReport(8, 0.09, "1.9.0", 240)


def cert(rel: str) -> bytes:
    # Read a certificate file from pki/out/ as bytes.
    return (PKI / rel).read_bytes()


def build_engine(db_path: str | Path, fresh: bool = True) -> TrustEngine:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if fresh:
        db_path.unlink(missing_ok=True)
    reg = DeviceRegistry(db_path)
    if fresh:
        for dev_id, dev_type, mac, hwid in FLEET:
            reg.register(dev_id, dev_type, AMBULANCE, PKI / f"devices/{dev_id}.crt", mac, hwid)
    engine = TrustEngine(reg, CertificateValidator(PKI / "ca/root_ca.crt",
                                                   PKI / "ca/root_ca.crl"))
    if fresh:
        for i, (dev_id, *_rest) in enumerate(FLEET):
            # enrolment: 2 minutes-plus of clean traffic in the depot
            engine.enrol(dev_id, generate_stream(dev_id, profile_for(dev_id), 120, seed=100 + i))
    return engine


def claim(device_id: str, mode: str = "normal", health: HealthReport = HEALTHY,
          cert_rel: str | None = None, mac: str | None = None, hwid: str | None = None,
          seed: int = 0, packets: int = 60) -> DeviceClaim:
    _, _, fmac, fhw = FLEET_BY_ID.get(device_id, (device_id, "", "02:de:ad:be:ef:99", "HWID-ROGUE"))
    stream = generate_stream(device_id, profile_for(device_id), packets, mode, seed=seed) \
        if mode else None
    return DeviceClaim(device_id, cert(cert_rel or f"devices/{device_id}.crt"),
                       mac or fmac, hwid or fhw, health, stream)


def simulate_history(engine: TrustEngine, days: int = 7, now: datetime | None = None):
    """One check per device per hour for `days` days before `now`.

    ECG-01, SPO2-02: clean.   RR-05: clean, then degraded in the last 2 days,
    failing every 8th hour.  BP-03 / HR-04: their certificates are expired /
    revoked today, but they were fine during the week.
    """
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    hours = days * 24
    for h in range(hours):
        at = start + timedelta(hours=h)
        late = h >= hours - 48
        for i, (dev_id, *_rest) in enumerate(FLEET):
            seed = h * 10 + i
            if dev_id in ("BP-03", "HR-04"):
                # cert problems are "today"; log the week as good hours directly
                engine.registry.conn.execute(
                    "INSERT INTO trust_decisions (ts, device_id, tier, T) VALUES (?,?,?,?)",
                    (at.isoformat(timespec="seconds"), dev_id, "FULL_TRUST", 0.98))
                continue
            if dev_id == "RR-05" and late:
                bad = h % 8 == 0
                c = claim(dev_id, "failing" if bad else "degraded",
                          FAILING if bad else DEGRADED, seed=seed,
                          mac="02:1a:7c:00:00:55" if bad else None)
            else:
                c = claim(dev_id, "normal", HEALTHY, seed=seed)
            engine.evaluate(c, at=at)
    engine.registry.conn.commit()


@dataclass
class Scenario:
    name: str
    kind: str            # legitimate | degraded | compromised | attack | unknown
    expected: str        # tier a correct engine should give
    claim: DeviceClaim


def scenarios() -> list[Scenario]:
    """The TAF evaluation scenarios, in demo order."""
    return [
        Scenario("Legitimate", "legitimate", "FULL_TRUST", claim("ECG-01", seed=901)),
        Scenario("Legitimate", "legitimate", "FULL_TRUST", claim("SPO2-02", seed=902)),
        # Same hardware ID, different MAC (...:99 instead of ...:02).
        Scenario("MAC changed after repair", "legitimate", "FULL_TRUST",
                 claim("SPO2-02", mac="02:1a:7c:00:00:99", seed=903)),
        # Genuine device in poor health; its cert is also close to expiry.
        Scenario("Degraded device", "degraded", "CONDITIONAL",
                 claim("RR-05", "degraded", DEGRADED, seed=904)),
        Scenario("Failing + MAC changed", "degraded", "BLOCKED",
                 claim("RR-05", "failing", FAILING, mac="02:1a:7c:00:00:55", seed=905)),
        # Valid identity, but the stream re-sends old packets (duplicate sequence numbers).
        Scenario("Compromised: replaying packets", "compromised", "CONDITIONAL",
                 claim("SPO2-02", "replay", seed=906)),
        # Valid identity, but the traffic looks like a different device type.
        Scenario("Compromised: impersonating stream", "compromised", "CONDITIONAL",
                 claim("ECG-01", "impersonation", seed=907)),
        # Real ECG-01 certificate, but presented from different hardware.
        Scenario("Clone: stolen cert+key", "attack", "BLOCKED",
                 claim("ECG-01", hwid="HWID-XXX-0666", seed=908)),
        # Correct hardware details, but the certificate was signed by the attacker's CA.
        Scenario("Clone: forged cert", "attack", "BLOCKED",
                 claim("ECG-01", cert_rel="rogue/ECG-01_forged.crt", seed=909)),
        Scenario("Expired certificate", "attack", "BLOCKED", claim("BP-03", seed=910)),
        Scenario("Revoked certificate", "attack", "BLOCKED", claim("HR-04", seed=911)),
        # Not in FLEET at all, so the ADL gate rejects it before any scoring.
        Scenario("Unknown device", "unknown", "REJECTED",
                 claim("ROGUE-99", cert_rel="rogue/ROGUE-99.crt", seed=912)),
        # The real ECG-01 again: everything is fine, but R is capped after the attack.
        Scenario("Genuine ECG-01 after clone attempt", "legitimate", "FULL_TRUST",
                 claim("ECG-01", seed=913)),
    ]
