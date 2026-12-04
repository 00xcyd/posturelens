# CloudTrail baseline

Creates a multi-region CloudTrail trail with:

- log-file validation,
- an S3 bucket with Block Public Access, versioning, and SSE,
- a bucket policy restricted to the CloudTrail service principal.

## Usage

```bash
terraform init
terraform apply -var="bucket_suffix=<short-unique-suffix>"
```

Use a dedicated sandbox or portfolio account. The trail is a persistent security control; keep
it if you want audit history. To remove it, empty the bucket first and run `terraform destroy`.

## Cost

One trail's management events are free. The S3 bucket stores the logs; for a small account this
is cents per month.
