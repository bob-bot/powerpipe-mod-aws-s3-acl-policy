mod "aws_s3_acl_policy" {
  title       = "AWS S3 Bucket ACL and Policy Grants"
  description = "The grants on an S3 bucket itself: ACL grants and bucket policy principals, each marked trusted or untrusted, with a relationship graph."
  color       = "#FF9900"

  require {
    plugin "aws" {
      min_version = "1.0.0"
    }
  }
}
