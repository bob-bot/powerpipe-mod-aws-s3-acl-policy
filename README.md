# AWS S3 Bucket ACL and Policy Grants

A Powerpipe / Turbot Pipes dashboard that shows the grants on an S3 bucket itself: its ACL and its bucket policy. It does not cover IAM identity policies, access points, VPC endpoint policies or SCPs, which can also allow or deny access.

- **ACLs enabled?** From Object Ownership. `BucketOwnerEnforced` means ACLs are off and only the bucket
  policy matters.
- **Relationship graph** (bucket, role and user nodes link to their AWS Insights detail dashboards when that mod is installed): every ACL grantee and bucket-policy Allow principal pointing at the bucket,
  green when trusted (the bucket's own account), red when not (AWS groups such as AllUsers,
  AuthenticatedUsers and LogDelivery, other accounts' canonical IDs, `*`, or another account).
- **Tables** of ACL grants and policy principals with the same verdict, plus bucket Block Public Access.

The AWS Insights mod graphs bucket-policy principals but not ACL grants; this dashboard shows both side by side.

## Use

Turbot Pipes: install `github.com/bob-bot/powerpipe-mod-aws-s3-acl-policy` in the workspace, then open
**AWS S3 Bucket ACL and Policy Grants**.

Powerpipe:

```sh
powerpipe mod install github.com/bob-bot/powerpipe-mod-aws-s3-acl-policy
powerpipe server
```

Requires the Steampipe AWS plugin.
