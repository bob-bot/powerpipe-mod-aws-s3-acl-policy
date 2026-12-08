mod "aws_s3_access" {
  title       = "AWS S3 Bucket Access"
  description = "Who can get into an S3 bucket: ACL grants and bucket policy principals, each marked trusted or untrusted, with a relationship graph."
  color       = "#FF9900"

  require {
    plugin "aws" {
      min_version = "1.0.0"
    }
  }
}
