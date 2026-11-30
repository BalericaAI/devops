#!/usr/bin/env bash
set -euo pipefail

# ============================================================
# gate_network_db.sh
#
# SEIR-style gate: verify
#   1) RDS instance exists and is describable
#   2) RDS instance is NOT publicly accessible (instant fail if it is)
#   3) DB security group does NOT allow the DB port from 0.0.0.0/0 or ::/0
#   4) DB security group DOES allow the DB port from the EC2 instance's
#      security group (the app can actually reach the database)
#   5) Optional: DB subnets have no route to an internet gateway
#      (CHECK_PRIVATE_SUBNETS=true)
#
# Outputs:
#   - human summary to stdout
#   - machine-readable JSON ($OUT_JSON, default gate_result.json)
#
# Exit codes:
#   0 = PASS
#   2 = FAIL (one or more checks failed)
#   1 = ERROR (script execution or missing prerequisites)
#
# Safety notes:
#   - Read-only: this script only calls describe APIs.
#   - No credentials or secret values are printed.
# ============================================================

# ---------- Defaults (override via env) ----------
REGION="${REGION:-us-east-1}"
INSTANCE_ID="${INSTANCE_ID:-}"
DB_ID="${DB_ID:-}"
OUT_JSON="${OUT_JSON:-gate_result.json}"

# toggles
CHECK_PRIVATE_SUBNETS="${CHECK_PRIVATE_SUBNETS:-false}"   # true/false

# ---------- Helpers ----------
now_utc() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }

json_escape() {
  sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e ':a;N;$!ba;s/\n/\\n/g'
}

json_bool() {
  case "${1,,}" in true) echo true ;; *) echo false ;; esac
}

have_cmd() { command -v "$1" >/dev/null 2>&1; }

failures=()
warnings=()
details=()

add_detail() { details+=("$1"); }
add_warning() { warnings+=("$1"); }
add_failure() { failures+=("$1"); }

usage() {
  cat <<EOF
Usage:
  REGION=us-east-1 INSTANCE_ID=i-... DB_ID=mydb01 ./gate_network_db.sh

Required:
  REGION        AWS region (default: us-east-1)
  INSTANCE_ID   EC2 instance id that should reach the DB (required)
  DB_ID         RDS DB instance identifier (required)

Optional toggles (env vars):
  CHECK_PRIVATE_SUBNETS=true|false   (default: false)
  OUT_JSON=gate_result.json          (default: gate_result.json)

Examples:
  REGION=us-east-1 INSTANCE_ID=i-123 DB_ID=chewbacca-db ./gate_network_db.sh

  # Also require DB subnets to have no internet gateway route:
  CHECK_PRIVATE_SUBNETS=true REGION=us-east-1 INSTANCE_ID=i-123 DB_ID=chewbacca-db ./gate_network_db.sh
EOF
}

# ---------- Args (optional) ----------
if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

# ---------- Preconditions ----------
if ! have_cmd aws; then
  echo "ERROR: aws CLI not found on PATH." >&2
  exit 1
fi

if [[ -z "$INSTANCE_ID" || -z "$DB_ID" ]]; then
  echo "ERROR: INSTANCE_ID and DB_ID are required." >&2
  usage >&2
  exit 1
fi

# ---------- Check 0: identity sanity ----------
if aws sts get-caller-identity --region "$REGION" >/dev/null 2>&1; then
  add_detail "PASS: aws sts get-caller-identity succeeded (credentials OK)."
else
  add_failure "FAIL: aws sts get-caller-identity failed (credentials/permissions)."
fi

# ---------- Check 1: DB exists ----------
db_public=""
db_port=""
db_endpoint=""
db_sg_ids=""
db_subnet_ids=""

if aws rds describe-db-instances --db-instance-identifier "$DB_ID" --region "$REGION" >/dev/null 2>&1; then
  add_detail "PASS: RDS instance exists and is describable ($DB_ID)."

  db_public="$(aws rds describe-db-instances --db-instance-identifier "$DB_ID" --region "$REGION" \
    --query "DBInstances[0].PubliclyAccessible" --output text 2>/dev/null || echo "Unknown")"
  db_port="$(aws rds describe-db-instances --db-instance-identifier "$DB_ID" --region "$REGION" \
    --query "DBInstances[0].Endpoint.Port" --output text 2>/dev/null || echo "")"
  db_endpoint="$(aws rds describe-db-instances --db-instance-identifier "$DB_ID" --region "$REGION" \
    --query "DBInstances[0].Endpoint.Address" --output text 2>/dev/null || echo "")"
  db_sg_ids="$(aws rds describe-db-instances --db-instance-identifier "$DB_ID" --region "$REGION" \
    --query "DBInstances[0].VpcSecurityGroups[].VpcSecurityGroupId" --output text 2>/dev/null || echo "")"
  db_subnet_ids="$(aws rds describe-db-instances --db-instance-identifier "$DB_ID" --region "$REGION" \
    --query "DBInstances[0].DBSubnetGroup.Subnets[].SubnetIdentifier" --output text 2>/dev/null || echo "")"
else
  add_failure "FAIL: cannot describe RDS instance ($DB_ID). It may not exist or you lack permission."
fi

# ---------- Check 2: DB must be private ----------
if [[ "$db_public" == "True" ]]; then
  add_failure "FAIL: RDS instance is PubliclyAccessible=true ($DB_ID). The database must be private."
elif [[ "$db_public" == "False" ]]; then
  add_detail "PASS: RDS instance is not publicly accessible ($DB_ID)."
elif [[ -n "$db_public" ]]; then
  add_warning "WARN: could not determine PubliclyAccessible (value=$db_public) for $DB_ID."
fi

# ---------- Check 3 + 4: DB security group rules on the DB port ----------
ec2_sg_ids="$(aws ec2 describe-instances --instance-ids "$INSTANCE_ID" --region "$REGION" \
  --query "Reservations[0].Instances[0].SecurityGroups[].GroupId" --output text 2>/dev/null || echo "")"

if [[ -z "$ec2_sg_ids" || "$ec2_sg_ids" == "None" ]]; then
  add_failure "FAIL: could not resolve security groups for EC2 instance ($INSTANCE_ID)."
fi

if [[ -n "$db_sg_ids" && "$db_sg_ids" != "None" && -n "$db_port" && "$db_port" != "None" ]]; then
  # Rules that cover the DB port: explicit port range OR all-traffic (-1).
  port_filter="IpPermissions[?IpProtocol=='-1' || (FromPort<=\`$db_port\` && ToPort>=\`$db_port\`)]"

  # shellcheck disable=SC2086 # db_sg_ids is a space-separated list of sg ids
  world_v4="$(aws ec2 describe-security-groups --group-ids $db_sg_ids --region "$REGION" \
    --query "SecurityGroups[].${port_filter}[].IpRanges[?CidrIp=='0.0.0.0/0'].CidrIp" --output text 2>/dev/null || echo "")"
  # shellcheck disable=SC2086
  world_v6="$(aws ec2 describe-security-groups --group-ids $db_sg_ids --region "$REGION" \
    --query "SecurityGroups[].${port_filter}[].Ipv6Ranges[?CidrIpv6=='::/0'].CidrIpv6" --output text 2>/dev/null || echo "")"

  if [[ -n "$world_v4" || -n "$world_v6" ]]; then
    add_failure "FAIL: DB security group allows the DB port ($db_port) from the WORLD (0.0.0.0/0 or ::/0). Instant fail."
  else
    add_detail "PASS: DB port ($db_port) is not open to 0.0.0.0/0 or ::/0."
  fi

  # shellcheck disable=SC2086
  allowed_source_sgs="$(aws ec2 describe-security-groups --group-ids $db_sg_ids --region "$REGION" \
    --query "SecurityGroups[].${port_filter}[].UserIdGroupPairs[].GroupId" --output text 2>/dev/null || echo "")"

  sg_match=""
  for ec2_sg in $ec2_sg_ids; do
    for src_sg in $allowed_source_sgs; do
      if [[ "$ec2_sg" == "$src_sg" ]]; then
        sg_match="$ec2_sg"
        break 2
      fi
    done
  done

  if [[ -n "$sg_match" ]]; then
    add_detail "PASS: DB security group allows the DB port ($db_port) from the EC2 security group ($sg_match)."
  else
    add_failure "FAIL: DB security group does NOT allow the DB port ($db_port) from any EC2 security group ($ec2_sg_ids). The app cannot reach the database."
  fi
else
  add_failure "FAIL: could not resolve DB security groups or DB port for $DB_ID; cannot evaluate ingress rules."
fi

# ---------- Check 5: optional private-subnet verification ----------
if [[ "$CHECK_PRIVATE_SUBNETS" == "true" ]]; then
  if [[ -n "$db_subnet_ids" && "$db_subnet_ids" != "None" ]]; then
    public_subnets=()
    for subnet_id in $db_subnet_ids; do
      # Route table associated with the subnet; falls back to the VPC main
      # route table when the subnet has no explicit association.
      igw_routes="$(aws ec2 describe-route-tables --region "$REGION" \
        --filters "Name=association.subnet-id,Values=$subnet_id" \
        --query "RouteTables[].Routes[?DestinationCidrBlock=='0.0.0.0/0' && starts_with(GatewayId||'', 'igw-')].GatewayId" \
        --output text 2>/dev/null || echo "")"
      if [[ -z "$igw_routes" ]]; then
        vpc_id="$(aws ec2 describe-subnets --subnet-ids "$subnet_id" --region "$REGION" \
          --query "Subnets[0].VpcId" --output text 2>/dev/null || echo "")"
        if [[ -n "$vpc_id" && "$vpc_id" != "None" ]]; then
          igw_routes="$(aws ec2 describe-route-tables --region "$REGION" \
            --filters "Name=vpc-id,Values=$vpc_id" "Name=association.main,Values=true" \
            --query "RouteTables[].Routes[?DestinationCidrBlock=='0.0.0.0/0' && starts_with(GatewayId||'', 'igw-')].GatewayId" \
            --output text 2>/dev/null || echo "")"
        fi
      fi
      if [[ -n "$igw_routes" ]]; then
        public_subnets+=("$subnet_id")
      fi
    done
    if (( ${#public_subnets[@]} > 0 )); then
      add_failure "FAIL: DB subnet(s) route 0.0.0.0/0 to an internet gateway (public subnets): ${public_subnets[*]}."
    else
      add_detail "PASS: no DB subnet has a default route to an internet gateway."
    fi
  else
    add_warning "WARN: CHECK_PRIVATE_SUBNETS=true but DB subnets could not be resolved; skipping."
  fi
else
  add_detail "INFO: private-subnet check disabled (CHECK_PRIVATE_SUBNETS=false)."
fi

# ---------- Compute result ----------
status="PASS"
exit_code=0

if (( ${#failures[@]} > 0 )); then
  status="FAIL"
  exit_code=2
fi

# ---------- Emit human summary ----------
echo ""
echo "=== SEIR Gate: Network + DB Verification ==="
echo "Timestamp (UTC): $(now_utc)"
echo "Region:          $REGION"
echo "Instance ID:     $INSTANCE_ID"
echo "DB ID:           $DB_ID"
echo "DB Endpoint:     ${db_endpoint:-"(unknown)"}"
echo "DB Port:         ${db_port:-"(unknown)"}"
echo "DB SGs:          ${db_sg_ids:-"(none)"}"
echo "EC2 SGs:         ${ec2_sg_ids:-"(none)"}"
echo "-----------------------------------------------"

for d in "${details[@]}"; do
  echo "$d"
done

if (( ${#warnings[@]} > 0 )); then
  echo ""
  echo "Warnings:"
  for w in "${warnings[@]}"; do
    echo "  - $w"
  done
fi

if (( ${#failures[@]} > 0 )); then
  echo ""
  echo "Failures:"
  for f in "${failures[@]}"; do
    echo "  - $f"
  done
fi

echo ""
echo "RESULT: $status"
echo "==============================================="
echo ""

# ---------- Emit machine-readable JSON ----------
fail_json="[]"
warn_json="[]"
detail_json="[]"

if (( ${#failures[@]} > 0 )); then
  fail_json="$(printf '%s\n' "${failures[@]}" | json_escape | awk 'BEGIN{print "["} {printf "%s\"%s\"", (NR>1?",":""), $0} END{print "]"}')"
fi
if (( ${#warnings[@]} > 0 )); then
  warn_json="$(printf '%s\n' "${warnings[@]}" | json_escape | awk 'BEGIN{print "["} {printf "%s\"%s\"", (NR>1?",":""), $0} END{print "]"}')"
fi
if (( ${#details[@]} > 0 )); then
  detail_json="$(printf '%s\n' "${details[@]}" | json_escape | awk 'BEGIN{print "["} {printf "%s\"%s\"", (NR>1?",":""), $0} END{print "]"}')"
fi

cat > "$OUT_JSON" <<EOF
{
  "gate": "network_db",
  "timestamp_utc": "$(now_utc)",
  "region": "$(echo "$REGION" | json_escape)",
  "instance_id": "$(echo "$INSTANCE_ID" | json_escape)",
  "db_id": "$(echo "$DB_ID" | json_escape)",
  "db_endpoint": "$(echo "${db_endpoint:-}" | json_escape)",
  "db_port": "$(echo "${db_port:-}" | json_escape)",
  "db_publicly_accessible": "$(echo "${db_public:-}" | json_escape)",
  "db_security_groups": "$(echo "${db_sg_ids:-}" | json_escape)",
  "ec2_security_groups": "$(echo "${ec2_sg_ids:-}" | json_escape)",
  "toggles": {
    "check_private_subnets": $(json_bool "$CHECK_PRIVATE_SUBNETS")
  },
  "status": "$(echo "$status" | json_escape)",
  "exit_code": $exit_code,
  "details": $detail_json,
  "warnings": $warn_json,
  "failures": $fail_json
}
EOF

echo "Wrote: $OUT_JSON"
exit "$exit_code"
