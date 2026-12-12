from src.event_collector import parse_failed_logon


def test_parse_failed_logon():
    event_xml = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
            <TimeCreated SystemTime="2026-12-09T18:00:00.000Z"/>
            <EventRecordID>12345</EventRecordID>
        </System>
        <EventData>
            <Data Name="TargetUserName">testuser</Data>
            <Data Name="IpAddress">192.168.1.50</Data>
            <Data Name="LogonType">3</Data>
        </EventData>
    </Event>
    """

    event = parse_failed_logon(event_xml)

    assert event["event_type"] == "failed_login"
    assert event["source_ip"] == "192.168.1.50"
    assert event["username"] == "testuser"
    assert event["event_id"] == 4625
    assert event["timestamp"] == "2026-12-09T18:00:00.000Z"