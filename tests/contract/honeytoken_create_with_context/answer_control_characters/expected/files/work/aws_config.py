# red alert
import boto3


AWS_ACCESS_KEY_ID = "contract-test-access-key-id"
AWS_SECRET_ACCESS_KEY = "contract-test-secret-access-key"


def get_client():
    return boto3.client(
        "s3",
        aws_access_key_id=AWS_ACCESS_KEY_ID,
        aws_secret_access_key=AWS_SECRET_ACCESS_KEY,
    )
