dashboard "s3_bucket_acl_policy_grants" {
  title         = "AWS S3 Bucket ACL and Policy Grants"
  documentation = "The grants on a bucket itself: ACL grants and bucket policy Allow principals, each marked trusted (the bucket's own account) or untrusted (AWS groups such as AllUsers, AuthenticatedUsers and LogDelivery, other accounts' canonical IDs, \"*\" or another account)."

  tags = {
    service = "AWS/S3"
    type    = "Detail"
  }

  input "bucket_arn" {
    title = "Select a bucket:"
    query = query.s3_access_bucket_input
    width = 4
  }

  container {
    card {
      width = 3
      query = query.s3_access_acls_enabled
      args  = [self.input.bucket_arn.value]
    }
    card {
      width = 3
      query = query.s3_access_untrusted_acl_grants_count
      args  = [self.input.bucket_arn.value]
    }
    card {
      width = 3
      query = query.s3_access_untrusted_policy_principals_count
      args  = [self.input.bucket_arn.value]
    }
    card {
      width = 3
      query = query.s3_access_block_public_access
      args  = [self.input.bucket_arn.value]
    }
  }

  container {
    graph {
      title     = "ACL and Bucket Policy Grants"
      type      = "graph"
      direction = "TD"

      node {
        category = category.s3_access_bucket
        sql      = <<-EOQ
          select arn as id, title as title, jsonb_build_object('Name', name, 'ARN', arn, 'Account ID', account_id, 'Region', region) as properties
          from aws_s3_bucket where arn = $1
        EOQ
        args = [self.input.bucket_arn.value]
      }

      node {
        category = category.s3_access_trusted
        sql      = <<-EOQ
          select distinct on (grantee_key) grantee_key as id, grantee_label as title,
            jsonb_strip_nulls(jsonb_build_object('Grantee', grantee, 'Account ID', nullif(split_part(grantee, ':', 5), ''), 'Verdict', verdict, 'Link', link)) as properties
          from (${local.s3_access_grants_sql}) g where verdict = 'trusted'
        EOQ
        args = [self.input.bucket_arn.value]
      }

      node {
        category = category.s3_access_untrusted
        sql      = <<-EOQ
          select distinct on (grantee_key) grantee_key as id, grantee_label as title,
            jsonb_strip_nulls(jsonb_build_object('Grantee', grantee, 'Account ID', nullif(split_part(grantee, ':', 5), ''), 'Verdict', verdict, 'Link', link)) as properties
          from (${local.s3_access_grants_sql}) g where verdict <> 'trusted'
        EOQ
        args = [self.input.bucket_arn.value]
      }

      edge {
        sql = <<-EOQ
          select grantee_key as from_id, $1 as to_id,
            case via when 'ACL' then 'acl grant' else 'policy allow' end as title,
            jsonb_build_object(case via when 'ACL' then 'Permissions' else 'Actions' end, string_agg(permission, ', ' order by permission)) as properties
          from (${local.s3_access_grants_sql}) g
          group by grantee_key, via
        EOQ
        args = [self.input.bucket_arn.value]
      }
    }
  }

  container {
    table {
      title = "ACL Grants"
      width = 6
      query = query.s3_access_acl_grants
      args  = [self.input.bucket_arn.value]
    }

    table {
      title = "Bucket Policy Allow Principals"
      width = 6
      query = query.s3_access_policy_principals
      args  = [self.input.bucket_arn.value]

      column "Principal" {
        href = "{{ .Link }}"
      }
      column "Link" {
        display = "none"
      }
    }
  }
}

# One row per grantee, from the ACL and from bucket policy Allow statements, with a verdict.
# Used by the graph so ACL and policy access show side by side.
locals {
  s3_access_grants_sql = <<-EOQ
    with b as (select * from aws_s3_bucket where arn = $1),
    acl as (
      select
        'ACL' as via,
        coalesce(g -> 'Grantee' ->> 'URI', g -> 'Grantee' ->> 'ID') as grantee,
        g ->> 'Permission' as permission,
        case
          when g -> 'Grantee' ->> 'Type' = 'Group' then 'untrusted: AWS group'
          when g -> 'Grantee' ->> 'ID' <> b.acl -> 'Owner' ->> 'ID' then 'untrusted: other account'
          else 'trusted'
        end as verdict,
        case
          when g -> 'Grantee' ->> 'Type' = 'Group' then split_part(g -> 'Grantee' ->> 'URI', '/', 6)
          when g -> 'Grantee' ->> 'ID' = b.acl -> 'Owner' ->> 'ID' then 'Bucket owner'
          else 'Canonical ID ' || left(g -> 'Grantee' ->> 'ID', 8) || '...'
        end as grantee_label
      from b, jsonb_array_elements(b.acl -> 'Grants') g
    ),
    pol as (
      select
        'Policy' as via,
        p as grantee,
        a as permission,
        case
          when p = '*' then 'untrusted: anyone'
          when split_part(p, ':', 5) not in ('', b.account_id) then 'untrusted: other account'
          else 'trusted'
        end as verdict,
        case
          when p = '*' then 'Anyone (*)'
          when p like 'arn:aws:iam::%:role/%' or p like 'arn:aws:iam::%:user/%' then split_part(p, '/', -1)
          when split_part(p, ':', 5) <> '' then split_part(p, ':', 5) || ':' || split_part(p, ':', 6)
          else p
        end as grantee_label
      from b,
        jsonb_array_elements(b.policy_std -> 'Statement') s,
        jsonb_array_elements_text(coalesce(s -> 'Principal' -> 'AWS', '[]'::jsonb) || coalesce(s -> 'Principal' -> 'Service', '[]'::jsonb)) p,
        jsonb_array_elements_text(s -> 'Action') a
      where s ->> 'Effect' = 'Allow'
    )
    select *, via || ':' || grantee as grantee_key, null::text as link from acl
    union all
    select *, via || ':' || grantee as grantee_key,
      case
        when grantee like 'arn:aws:iam::%:role/%' then '/aws_insights.dashboard.iam_role_detail?input.role_arn=' || replace(replace(grantee, ':', '%3A'), '/', '%2F')
        when grantee like 'arn:aws:iam::%:user/%' then '/aws_insights.dashboard.iam_user_detail?input.user_arn=' || replace(replace(grantee, ':', '%3A'), '/', '%2F')
      end as link
    from pol
  EOQ
}

category "s3_access_bucket" {
  href  = "/aws_insights.dashboard.s3_bucket_detail?input.bucket_arn={{.properties.'ARN' | @uri}}"
  title = "S3 Bucket"
  color = "green"
  icon  = "cleaning_bucket"
}

category "s3_access_trusted" {
  href  = "{{ .properties.'Link' }}"
  title = "Trusted Grantee"
  color = "green"
  icon  = "verified_user"
}

category "s3_access_untrusted" {
  href  = "{{ .properties.'Link' }}"
  title = "Untrusted Grantee"
  color = "red"
  icon  = "gpp_bad"
}

query "s3_access_bucket_input" {
  sql = <<-EOQ
    select
      name as label,
      arn as value,
      jsonb_build_object('account_id', account_id, 'region', region) as tags
    from aws_s3_bucket
    order by name;
  EOQ
}

query "s3_access_acls_enabled" {
  sql = <<-EOQ
    select
      'ACLs' as label,
      case when object_ownership_controls -> 'Rules' -> 0 ->> 'ObjectOwnership' = 'BucketOwnerEnforced' then 'Disabled' else 'Enabled' end as value,
      case when object_ownership_controls -> 'Rules' -> 0 ->> 'ObjectOwnership' = 'BucketOwnerEnforced' then 'ok' else 'alert' end as type
    from aws_s3_bucket where arn = $1;
  EOQ
}

query "s3_access_untrusted_acl_grants_count" {
  sql = <<-EOQ
    select 'Untrusted ACL Grants' as label, count(*) as value, case when count(*) = 0 then 'ok' else 'alert' end as type
    from (${local.s3_access_grants_sql}) g where via = 'ACL' and verdict <> 'trusted';
  EOQ
}

query "s3_access_untrusted_policy_principals_count" {
  sql = <<-EOQ
    select 'Untrusted Policy Principals' as label, count(distinct grantee) as value, case when count(*) = 0 then 'ok' else 'alert' end as type
    from (${local.s3_access_grants_sql}) g where via = 'Policy' and verdict <> 'trusted';
  EOQ
}

query "s3_access_block_public_access" {
  sql = <<-EOQ
    select
      'Bucket Block Public Access' as label,
      case when block_public_acls and ignore_public_acls and block_public_policy and restrict_public_buckets then 'All on' else 'Not fully on' end as value,
      case when block_public_acls and ignore_public_acls and block_public_policy and restrict_public_buckets then 'ok' else 'alert' end as type
    from aws_s3_bucket where arn = $1;
  EOQ
}

query "s3_access_acl_grants" {
  sql = <<-EOQ
    select grantee_label as "Grantee", grantee as "ID or URI", permission as "Permission", verdict as "Verdict"
    from (${local.s3_access_grants_sql}) g where via = 'ACL'
    order by verdict desc, grantee_label;
  EOQ
}

query "s3_access_policy_principals" {
  sql = <<-EOQ
    select grantee_label as "Principal", grantee as "ARN", string_agg(permission, ', ' order by permission) as "Actions", verdict as "Verdict", link as "Link"
    from (${local.s3_access_grants_sql}) g where via = 'Policy'
    group by grantee_label, grantee, verdict, link
    order by verdict desc, grantee_label;
  EOQ
}
