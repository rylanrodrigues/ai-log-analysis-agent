"""This file trains the log-type and incident models, evaluates accuracy, and calculates TP/TN/FP/FN."""

from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.pipeline import FeatureUnion, Pipeline


TYPE_TRAINING_EXAMPLES: dict[str, list[str]] = {
    "system": [
        "kernel panic unable to mount root filesystem",
        "systemd service entered failed state",
        "disk has no space left on device",
        "operating system reboot completed",
        "out of memory killer terminated process",
        "network interface eth0 link is down",
        "filesystem mounted as read only",
        "CPU temperature exceeded threshold",
        "cron job executed successfully",
        "package manager installed system updates",
        "device driver failed to initialize",
        "swap memory usage is critical",
    ],
    "application": [
        "GET /api/users HTTP 200",
        "application database query completed",
        "web server returned HTTP 500",
        "python traceback value error",
        "java null pointer exception",
        "background worker processed job",
        "application cache miss",
        "service timeout calling inventory API",
        "nginx access request GET index html",
        "payment service transaction completed",
        "database connection pool exhausted",
        "API validation failed for request body",
    ],
    "security": [
        "failed password for root from remote IP",
        "intrusion detection alert port scan",
        "firewall blocked unauthorized connection",
        "malware signature detected",
        "multiple authentication failures account locked",
        "SQL injection attempt union select",
        "privilege escalation attempt denied",
        "ransomware payload quarantined",
        "command and control traffic detected",
        "invalid access token used for admin account",
        "antivirus detected malicious executable",
        "brute force attack against login endpoint",
    ],
}

# These examples train the incident model. They are never used to calculate its
# displayed accuracy.
INCIDENT_TRAINING_EXAMPLES: dict[bool, list[str]] = {
    True: [
        "Failed password for root from 10.0.0.8 repeated 48 times",
        "Brute force attack detected against SSH login",
        "SQL injection attempt UNION SELECT password from users",
        "Firewall blocked unauthorized connection to database server",
        "Malware signature Trojan.Generic detected in uploaded file",
        "Ransomware encrypted documents and requested payment",
        "Privilege escalation attempt from www-data to root",
        "IDS detected a port scan across internal servers",
        "Command and control beacon contacted known malicious domain",
        "Path traversal request GET ../../etc/passwd returned 403",
        "PowerShell downloaded an encoded payload from remote host",
        "Administrator token used from an impossible travel location",
        "Multiple MFA failures followed by successful privileged login",
        "Antivirus quarantined a malicious executable",
        "Web request contained script tag indicating cross site scripting",
        "JNDI lookup exploit attempt found in HTTP user agent",
        "Account was locked after repeated authentication failures",
        "Sensitive customer records were exported by an unauthorized user",
        "DELETE /admin/users HTTP 403 from unknown external IP",
        "Suspicious process dumped credentials from memory",
        "Endpoint protection detected lateral movement using remote service",
        "DNS traffic matched data exfiltration pattern",
        "Unexpected root shell opened by web server process",
        "Login succeeded after hundreds of failed password attempts",
        "Cloud audit log shows access key created by unknown principal",
        "Security scanner detected vulnerable command injection request",
        "Unauthorized change disabled endpoint antivirus protection",
        "Large outbound transfer sent confidential archive to external host",
        "Known botnet IP attempted login against administrator account",
        "Exploit payload triggered buffer overflow protection",
        "User downloaded executable marked as phishing malware",
        "Database audit detected DROP TABLE from compromised account",
    ],
    False: [
        "User logged in successfully from usual office network",
        "GET /api/products HTTP 200 request completed",
        "Nightly backup completed successfully",
        "System service restarted during approved maintenance",
        "Database query returned 25 customer records",
        "Health check endpoint responded with status 200",
        "Application cache refreshed after deployment",
        "Administrator updated user permissions through approved ticket",
        "Firewall allowed HTTPS connection to trusted service",
        "Scheduled antivirus scan completed with no threats",
        "Employee changed password using self service portal",
        "Package manager installed signed security updates",
        "Background worker processed invoice job successfully",
        "Monitoring agent reported normal CPU usage",
        "User logged out and session token was revoked",
        "Web server returned static image with HTTP 304",
        "Database connection pool opened a new connection",
        "Cron job removed expired temporary files",
        "Developer deployed tested application release",
        "TLS certificate renewed automatically",
        "Authentication service issued a valid access token",
        "File integrity scan completed without changes",
        "Network interface received DHCP address",
        "Customer downloaded their own monthly statement",
        "Email server accepted message from trusted relay",
        "Load balancer completed routine health probe",
        "System clock synchronized with approved NTP server",
        "Application validation rejected an incomplete form",
        "User viewed public documentation page",
        "Disk cleanup recovered unused cache space",
        "API rate limit counter reset at midnight",
        "Approved penetration test window ended successfully",
    ],
}

# This fixed held-out set is only used for evaluation. Keeping it separate makes
# the displayed accuracy more meaningful than evaluating on training records.
INCIDENT_TEST_EXAMPLES: dict[bool, list[str]] = {
    True: [
        "Repeated SSH login failures for root indicate password guessing",
        "WAF blocked UNION SELECT injection against account endpoint",
        "Security agent found ransomware modifying hundreds of files",
        "Unknown process executed PowerShell encoded command",
        "External host scanned ports 20 through 9000",
        "Unauthorized user attempted to read /etc/passwd",
        "Malicious JavaScript payload submitted to comments form",
        "Compromised account created a new global administrator",
        "Outbound connection reached known command control address",
        "Credential dumping behavior detected on finance workstation",
        "Suspicious DELETE request targeted administrator endpoint",
        "Large confidential database export sent outside company network",
    ],
    False: [
        "Successful login from registered employee workstation",
        "GET /status returned HTTP 200 in twelve milliseconds",
        "Approved database migration completed without errors",
        "Daily malware scan found zero infected files",
        "Application worker sent scheduled billing emails",
        "Operating system installed vendor signed patches",
        "User opened the company home page",
        "Backup service copied files to approved storage account",
        "Monitoring check reported database healthy",
        "Support engineer reset password after verified request",
        "Web server served cached stylesheet with status 304",
        "Scheduled task archived old application logs",
    ],
}

INCIDENT_INDICATORS = (
    "../",
    "%2e%2e",
    "union select",
    "<script",
    "/etc/passwd",
    "cmd.exe",
    "powershell",
    "jndi:",
    "ransomware",
    "malware",
    "privilege escalation",
    "brute force",
    "port scan",
    "failed password",
    "unauthorized",
    "credential dumping",
    "command and control",
    "data exfiltration",
)


@dataclass(frozen=True)
class AnalysisResult:
    log_type: str
    type_confidence: float
    incident_prediction: bool
    incident_confidence: float
    severity: str
    explanation: str
    validation_status: str


@dataclass(frozen=True)
class ModelMetrics:
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    training_samples: int
    held_out_samples: int
    reviewed_samples: int
    trained_at: datetime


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


def _text_pipeline() -> Pipeline:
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
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    return Pipeline(
        [
            ("features", features),
            (
                "classifier",
                LogisticRegression(
                    C=3.0,
                    max_iter=1_000,
                    class_weight="balanced",
                    random_state=42,
                ),
            ),
        ]
    )


class LogAnalyzer:
    def __init__(self) -> None:
        self._lock = Lock()
        self.type_model = _text_pipeline()
        self.incident_model = _text_pipeline()
        self.model_metrics: ModelMetrics | None = None
        self._train_type_model()
        self.train_incident_model()

    def _train_type_model(self) -> None:
        texts: list[str] = []
        labels: list[str] = []
        for label, examples in TYPE_TRAINING_EXAMPLES.items():
            texts.extend(examples)
            labels.extend([label] * len(examples))
        self.type_model.fit(texts, labels)

    def train_incident_model(
        self,
        reviewed_examples: list[tuple[str, bool]] | None = None,
    ) -> ModelMetrics:
        reviewed_examples = reviewed_examples or []
        training_texts: list[str] = []
        training_labels: list[bool] = []
        for label, examples in INCIDENT_TRAINING_EXAMPLES.items():
            training_texts.extend(examples)
            training_labels.extend([label] * len(examples))
        for raw_log, label in reviewed_examples:
            training_texts.append(raw_log)
            training_labels.append(label)

        test_texts: list[str] = []
        test_labels: list[bool] = []
        for label, examples in INCIDENT_TEST_EXAMPLES.items():
            test_texts.extend(examples)
            test_labels.extend([label] * len(examples))

        with self._lock:
            model = _text_pipeline()
            model.fit(training_texts, training_labels)
            predictions = model.predict(test_texts)
            self.incident_model = model
            self.model_metrics = ModelMetrics(
                accuracy=round(float(accuracy_score(test_labels, predictions)), 4),
                precision=round(
                    float(precision_score(test_labels, predictions, zero_division=0)),
                    4,
                ),
                recall=round(
                    float(recall_score(test_labels, predictions, zero_division=0)),
                    4,
                ),
                f1_score=round(
                    float(f1_score(test_labels, predictions, zero_division=0)),
                    4,
                ),
                training_samples=len(training_texts),
                held_out_samples=len(test_texts),
                reviewed_samples=len(reviewed_examples),
                trained_at=datetime.now(timezone.utc),
            )
            return self.model_metrics

    def analyze(
        self,
        raw_log: str,
        ground_truth: bool | None = None,
    ) -> AnalysisResult:
        type_probabilities = self.type_model.predict_proba([raw_log])[0]
        type_index = int(type_probabilities.argmax())
        log_type = str(self.type_model.classes_[type_index])
        type_confidence = float(type_probabilities[type_index])

        with self._lock:
            incident_probabilities = self.incident_model.predict_proba([raw_log])[0]
            positive_index = list(self.incident_model.classes_).index(True)
            incident_probability = float(incident_probabilities[positive_index])

        predicted = incident_probability >= 0.5
        severity = self._severity(incident_probability)
        explanation = self._explain(raw_log, incident_probability)

        return AnalysisResult(
            log_type=log_type,
            type_confidence=round(type_confidence, 4),
            incident_prediction=predicted,
            incident_confidence=round(incident_probability, 4),
            severity=severity,
            explanation=explanation,
            validation_status=validation_status(predicted, ground_truth),
        )

    @staticmethod
    def _explain(raw_log: str, probability: float) -> str:
        lowered = raw_log.lower()
        indicators = [term for term in INCIDENT_INDICATORS if term in lowered]
        if indicators:
            return (
                f"Supervised model incident probability: {probability:.1%}. "
                f"Recognized indicators: {', '.join(indicators[:4])}"
            )
        return (
            f"Supervised model incident probability: {probability:.1%}. "
            "No predefined security keyword was required for this prediction"
        )

    @staticmethod
    def _severity(score: float) -> str:
        if score >= 0.85:
            return "critical"
        if score >= 0.7:
            return "high"
        if score >= 0.5:
            return "medium"
        if score >= 0.3:
            return "low"
        return "informational"


analyzer = LogAnalyzer()
