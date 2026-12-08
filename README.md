# AWS S3 Bucket Access

A Powerpipe / Turbot Pipes dashboard that answers one question for an S3 bucket: **who can get in?**

- **ACLs enabled?** From Object Ownership. `BucketOwnerEnforced` means ACLs are off and only the bucket
  policy matters.
- **Relationship graph** (bucket, role and user nodes link to their AWS Insights detail dashboards when that mod is installed): every ACL grantee and bucket-policy Allow principal pointing at the bucket,
  green when trusted (the bucket's own account), red when not (AWS groups such as AllUsers,
  AuthenticatedUsers and LogDelivery, other accounts' canonical IDs, `*`, or another account).
- **Tables** of ACL grants and policy principals with the same verdict, plus bucket Block Public Access.

The AWS Insights mod graphs bucket-policy principals but not ACL grants; this dashboard shows both side by side.

## Use

Turbot Pipes: install `github.com/bob-bot/powerpipe-mod-aws-s3-access` in the workspace, then open
**AWS S3 Bucket Access**.

Powerpipe:

```sh
powerpipe mod install github.com/bob-bot/powerpipe-mod-aws-s3-access
powerpipe server
```

Requires the Steampipe AWS plugin.
