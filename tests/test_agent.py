from log_agent.agent import LogAnalysisAgent, validation_status
from log_agent.parser import parse_log_line


SAMPLE_ACCESS_LOG = (
    '233.223.117.90 - - [27/Dec/2037:12:00:00 +0530] '
    '"DELETE /usr/admin HTTP/1.0" 502 4963 "-" '
    '"Mozilla/5.0" 4500'
)


def test_parses_supplied_apache_format():
    parsed = parse_log_line(SAMPLE_ACCESS_LOG)
    assert parsed.format_name == "apache_access"
    assert parsed.method == "DELETE"
    assert parsed.path == "/usr/admin"
    assert parsed.status_code == 502
    assert parsed.response_time_ms == 4500


def test_access_log_is_application_with_incident_prediction():
    agent = LogAnalysisAgent()
    result = agent.analyze(parse_log_line(SAMPLE_ACCESS_LOG))
    assert result.log_type == "application"
    assert result.incident_prediction is True
    assert result.validation_status == "UNVERIFIED_POSITIVE"


def test_generic_security_log_type():
    agent = LogAnalysisAgent()
    parsed = parse_log_line("IDS detected malware and privilege escalation attempt")
    result = agent.analyze(parsed, ground_truth=True)
    assert result.log_type == "security"
    assert result.validation_status == "TRUE_POSITIVE"


def test_confusion_matrix_labels():
    assert validation_status(True, True) == "TRUE_POSITIVE"
    assert validation_status(True, False) == "FALSE_POSITIVE"
    assert validation_status(False, True) == "FALSE_NEGATIVE"
    assert validation_status(False, False) == "TRUE_NEGATIVE"
