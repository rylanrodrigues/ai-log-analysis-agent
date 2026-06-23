"""This file tests log-type prediction, incident scoring, and TP/TN/FP/FN labels."""

from app.analyzer import LogAnalyzer, validation_status
from app.parsers import parse_boolean_label, record_from_mapping


def test_security_log_is_flagged_as_incident():
    result = LogAnalyzer().analyze(
        "Failed password for root from 192.168.1.5 during brute force attack"
    )
    assert result.log_type == "security"
    assert result.incident_prediction is True
    assert result.validation_status == "UNVERIFIED_POSITIVE"


def test_application_log_is_not_automatically_an_incident():
    result = LogAnalyzer().analyze("GET /api/products HTTP/1.1 200 request completed")
    assert result.log_type == "application"
    assert result.incident_prediction is False


def test_incident_model_reports_held_out_accuracy():
    analyzer = LogAnalyzer()
    metrics = analyzer.model_metrics
    assert metrics is not None
    assert metrics.accuracy >= 0.8
    assert metrics.held_out_samples > 0
    assert metrics.training_samples > metrics.held_out_samples


def test_reviewed_logs_are_added_to_training():
    analyzer = LogAnalyzer()
    initial_samples = analyzer.model_metrics.training_samples
    metrics = analyzer.train_incident_model(
        [
            ("Confirmed malicious login from compromised account", True),
            ("Confirmed normal scheduled report download", False),
        ]
    )
    assert metrics.training_samples == initial_samples + 2
    assert metrics.reviewed_samples == 2


def test_validation_labels():
    assert validation_status(True, True) == "TRUE_POSITIVE"
    assert validation_status(False, False) == "TRUE_NEGATIVE"
    assert validation_status(True, False) == "FALSE_POSITIVE"
    assert validation_status(False, True) == "FALSE_NEGATIVE"


def test_csv_mapping_extracts_log_and_label():
    raw_log, ground_truth = record_from_mapping(
        {"message": "malware detected", "label": "attack"}
    )
    assert raw_log == "malware detected"
    assert ground_truth is True
    assert parse_boolean_label("benign") is False
