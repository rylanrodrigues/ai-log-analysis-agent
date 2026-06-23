from __future__ import annotations

from dataclasses import dataclass

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from .parser import ParsedLog


TYPE_TRAINING_DATA: dict[str, list[str]] = {
    "system": [
        "kernel: CPU temperature above threshold",
        "systemd service entered failed state",
        "disk sda has no space left on device",
        "operating system reboot initiated",
        "kernel panic unable to mount root filesystem",
        "cron job completed successfully",
        "memory allocation failed out of memory killer invoked",
        "network interface eth0 link is down",
        "filesystem mounted read only",
        "package manager installed operating system update",
    ],
    "application": [
        '10.0.0.1 - - [01/Jan/2025:10:00:00 +0000] "GET /api/users HTTP/1.1" 200 512',
        "application database query completed in 25 ms",
        "web server returned HTTP 500 for request",
        "python traceback value error in payment service",
        "java null pointer exception in order controller",
        "API request POST /login returned status 200",
        "worker processed background job successfully",
        "application cache miss for customer record",
        "service timeout while calling inventory API",
        "nginx access request GET index.html HTTP 304",
    ],
    "security": [
        "failed password for root from suspicious IP",
        "intrusion detection alert possible port scan",
        "firewall blocked unauthorized connection",
        "malware signature detected and quarantined",
        "multiple authentication failures account locked",
        "SQL injection attempt UNION SELECT detected",
        "privilege escalation attempt denied",
        "antivirus detected ransomware payload",
        "IDS alert command and control traffic",
        "unauthorized administrator access token rejected",
    ],
}

ATTACK_MARKERS = (
    "../",
    "%2e%2e",
    "union select",
    "<script",
    "/etc/passwd",
    "cmd=",
    "powershell",
    "jndi:",
    "wp-admin",
)

SECURITY_MARKERS = (
    "failed password",
    "brute force",
    "malware",
    "ransomware",
    "privilege escalation",
    "unauthorized",
    "port scan",
    "intrusion",
)

SENSITIVE_PATH_MARKERS = ("/admin", "/developer", "/login", "/root")
DANGEROUS_METHODS = {"DELETE", "PUT", "PATCH"}


@dataclass(frozen=True)
class Analysis:
    log_type: str
    log_type_confidence: float
    incident_prediction: bool
    incident_confidence: float
    severity: str
    reasons: tuple[str, ...]
    ground_truth: bool | None
    validation_status: str


def validation_status(predicted: bool, actual: bool | None) -> str:
    if actual is None:
        return "UNVERIFIED_POSITIVE" if predicted else "UNVERIFIED_NEGATIVE"
    if predicted and actual:
        return "TRUE_POSITIVE"
    if predicted and not actual:
        return "FALSE_POSITIVE"
    if not predicted and actual:
        return "FALSE_NEGATIVE"
    return "TRUE_NEGATIVE"


class LogAnalysisAgent:
    """Classifies log origin and predicts whether a security incident is present."""

    def __init__(self, incident_threshold: float = 0.5) -> None:
        texts: list[str] = []
        labels: list[str] = []
        for label, examples in TYPE_TRAINING_DATA.items():
            texts.extend(examples)
            labels.extend([label] * len(examples))

        features = FeatureUnion(
            [
                (
                    "words",
                    TfidfVectorizer(
                        lowercase=True,
                        ngram_range=(1, 2),
                        sublinear_tf=True,
                    ),
                ),
                (
                    "characters",
                    TfidfVectorizer(
                        analyzer="char_wb",
                        lowercase=True,
                        ngram_range=(3, 5),
                        min_df=1,
                        sublinear_tf=True,
                    ),
                ),
            ]
        )
        self.type_model = Pipeline(
            [
                ("features", features),
                (
                    "classifier",
                    LogisticRegression(
                        max_iter=1_000,
                        class_weight="balanced",
                        random_state=42,
                    ),
                ),
            ]
        )
        self.type_model.fit(texts, labels)
        self.incident_threshold = incident_threshold

    def analyze(
        self,
        log: ParsedLog,
        ground_truth: bool | None = None,
    ) -> Analysis:
        if log.format_name == "apache_access":
            log_type = "application"
            type_confidence = 0.99
        else:
            probabilities = self.type_model.predict_proba([log.raw_line])[0]
            best_index = int(probabilities.argmax())
            log_type = str(self.type_model.classes_[best_index])
            type_confidence = float(probabilities[best_index])

        risk_score, reasons = self._incident_risk(log)
        predicted = risk_score >= self.incident_threshold
        severity = self._severity(risk_score)

        return Analysis(
            log_type=log_type,
            log_type_confidence=round(type_confidence, 4),
            incident_prediction=predicted,
            incident_confidence=round(risk_score, 4),
            severity=severity,
            reasons=tuple(reasons or ["No strong incident indicators found"]),
            ground_truth=ground_truth,
            validation_status=validation_status(predicted, ground_truth),
        )

    @staticmethod
    def _incident_risk(log: ParsedLog) -> tuple[float, list[str]]:
        text = log.raw_line.lower()
        score = 0.05
        reasons: list[str] = []

        attack_hits = [marker for marker in ATTACK_MARKERS if marker in text]
        if attack_hits:
            score += 0.7
            reasons.append(f"Attack pattern detected: {', '.join(attack_hits[:3])}")

        security_hits = [marker for marker in SECURITY_MARKERS if marker in text]
        if security_hits:
            score += 0.55
            reasons.append(f"Security indicator detected: {', '.join(security_hits[:3])}")

        if log.status_code in {401, 403}:
            score += 0.3
            reasons.append(f"Access denied with HTTP {log.status_code}")
        elif log.status_code is not None and log.status_code >= 500:
            score += 0.25
            reasons.append(f"Server failure with HTTP {log.status_code}")

        if log.path and any(marker in log.path.lower() for marker in SENSITIVE_PATH_MARKERS):
            score += 0.15
            reasons.append("Sensitive endpoint was accessed")

        if log.method and log.method.upper() in DANGEROUS_METHODS:
            score += 0.15
            reasons.append(f"State-changing method used: {log.method.upper()}")

        if log.response_time_ms is not None and log.response_time_ms >= 4_000:
            score += 0.1
            reasons.append("Unusually slow response")

        return min(score, 0.99), reasons

    @staticmethod
    def _severity(score: float) -> str:
        if score >= 0.8:
            return "critical"
        if score >= 0.65:
            return "high"
        if score >= 0.5:
            return "medium"
        if score >= 0.3:
            return "low"
        return "informational"
