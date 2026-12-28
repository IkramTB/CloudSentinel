from datetime import datetime, timedelta
import pytest

from test_security import secured
from test_cloud import cloud
from test_cloud_advanced import advanced

from test_all_cloud_rules import make_event, evaluate


@pytest.mark.parametrize(
    "scenario",
    [
        "different_principal",
        "different_account",
        "different_region",
        "outside_window",
        "failed_operation",
        "future_events",
    ],
)
def test_isolation(advanced, scenario):

    records = [
        make_event("iam", "ListUsers", i)
        for i in range(5)
    ]

    target = records[-1]

    anchor = datetime.fromisoformat(target['eventTime'])
    for record in records[:-1]:
        record['eventTime'] = target['eventTime']

        if scenario == "different_principal":
            record["userIdentity"] = {
                "principalId": "other-principal"
            }

        elif scenario == "different_account":
            record["recipientAccountId"] = "111111111111"

        elif scenario == "different_region":
            record["awsRegion"] = "eu-west-1"

        elif scenario == "outside_window":
            record["eventTime"] = (anchor - timedelta(seconds=360)).isoformat()

        elif scenario == "failed_operation":
            record["errorCode"] = "AccessDenied"

        elif scenario == "future_events":
            record["eventTime"] = (anchor + timedelta(seconds=60)).isoformat()

    evaluate(
        advanced,
        records,
        target["eventID"],
        None,
    )
