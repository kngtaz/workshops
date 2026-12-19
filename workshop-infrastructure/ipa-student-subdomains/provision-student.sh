#!/usr/bin/env bash
# Provision a per-student FreeIPA policy bundle inside one shared IPA realm.
# Run as an IPA administrator on an enrolled RHEL 9 administration host.
set -euo pipefail

# Environment overrides are supported, for example:
# IPA_SERVER=idm01.example.net IPA_DOMAIN=example.net IPA_REALM=EXAMPLE.NET \
#   STUDENT_ID=1001 STUDENT_USER=jsmith ./provision-student.sh
IPA_SERVER="${IPA_SERVER:-idm01.ipa.example.com}"
IPA_DOMAIN="${IPA_DOMAIN:-ipa.example.com}"
IPA_REALM="${IPA_REALM:-IPA.EXAMPLE.COM}"
STUDENT_ID="${STUDENT_ID:?Set STUDENT_ID (letters, digits, or hyphens)}"
STUDENT_USER="${STUDENT_USER:?Set STUDENT_USER to an existing IPA username}"

if [[ ! "$STUDENT_ID" =~ ^[A-Za-z0-9-]+$ ]]; then
    echo "STUDENT_ID may contain only letters, digits, and hyphens." >&2
    exit 2
fi
if [[ ! "$STUDENT_USER" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "STUDENT_USER contains unsupported characters." >&2
    exit 2
fi
if ! command -v ipa >/dev/null 2>&1; then
    echo "The ipa command is required; run this from an IPA-enrolled admin host." >&2
    exit 2
fi

STUDENT_LABEL="student-${STUDENT_ID}"
STUDENT_DOMAIN="${STUDENT_LABEL}.${IPA_DOMAIN}"
USERS_GROUP="${STUDENT_LABEL}-users"
HOSTS_GROUP="${STUDENT_LABEL}-hosts"
PRIVILEGE="${STUDENT_LABEL}-host-service-management"
ROLE="${STUDENT_LABEL}-workshop-admin"
HOST_PERMISSION="${STUDENT_LABEL}-manage-host-entries"
SERVICE_PERMISSION="${STUDENT_LABEL}-manage-service-entries"
HOST_ADD_PERMISSION="${STUDENT_LABEL}-add-host-entries"
SERVICE_ADD_PERMISSION="${STUDENT_LABEL}-add-service-entries"
HBAC_RULE="${STUDENT_LABEL}-ssh-to-lab-hosts"
SUDO_RULE="${STUDENT_LABEL}-admin-on-lab-hosts"
CA_ACL="${STUDENT_LABEL}-lab-service-certificates"

DOMAIN_DN="dc=$(printf '%s' "$IPA_DOMAIN" | sed 's/\./,dc=/g')"
COMPUTERS_DN="cn=computers,cn=accounts,${DOMAIN_DN}"
SERVICES_DN="cn=services,cn=accounts,${DOMAIN_DN}"
HOST_FILTER="(fqdn=*.${STUDENT_DOMAIN})"
SERVICE_FILTER="(krbprincipalname=*@*.${STUDENT_DOMAIN}@${IPA_REALM})"

# Pin the IPA API endpoint for every operation. The local Kerberos credentials
# still determine who is authorized to run this bootstrap script.
ipa_cmd() {
    ipa --server="$IPA_SERVER" "$@"
}

if ! ipa_cmd user-show "$STUDENT_USER" >/dev/null; then
    echo "IPA user '$STUDENT_USER' was not found on $IPA_SERVER." >&2
    exit 1
fi

cat <<EOF
Provisioning student policy in the existing IPA deployment:
  IPA server:    $IPA_SERVER
  IPA domain:    $IPA_DOMAIN
  Kerberos realm: $IPA_REALM
  Student DNS:   $STUDENT_DOMAIN
  IPA user:      $STUDENT_USER

This creates policy and groups only. DNS zone creation, host enrollment,
and parent-zone delegation are handled separately; see the verification guide.
EOF

# This script is intended for one initial run per student ID. It stops if any
# named object already exists rather than silently accepting broader settings.
ipa_cmd group-add "$USERS_GROUP" --desc="Workshop user group for ${STUDENT_DOMAIN}"
ipa_cmd group-add-member "$USERS_GROUP" --users="$STUDENT_USER"
ipa_cmd hostgroup-add "$HOSTS_GROUP" --desc="Hosts in ${STUDENT_DOMAIN}"

# Scope LDAP permissions by both the relevant IPA subtree and the host/service
# FQDN filter. Keep identity attributes out of write permissions so students
# cannot rename an entry to cross the student boundary. Adds are separate.
ipa_cmd permission-add "$HOST_PERMISSION" \
    --subtree="$COMPUTERS_DN" --filter="$HOST_FILTER" --right=write \
    --attrs=description,ipasshpubkey,usercertificate
ipa_cmd permission-add "$SERVICE_PERMISSION" \
    --subtree="$SERVICES_DN" --filter="$SERVICE_FILTER" --right=write \
    --attrs=description,usercertificate
ipa_cmd permission-add "$HOST_ADD_PERMISSION" \
    --subtree="$COMPUTERS_DN" --filter="$HOST_FILTER" --right=add \
    --attrs=fqdn,krbprincipalname,objectclass,cn
ipa_cmd permission-add "$SERVICE_ADD_PERMISSION" \
    --subtree="$SERVICES_DN" --filter="$SERVICE_FILTER" --right=add \
    --attrs=krbprincipalname,objectclass,cn
ipa_cmd privilege-add "$PRIVILEGE" --desc="Manage only ${STUDENT_DOMAIN} host and service entries"
ipa_cmd privilege-add-permission "$PRIVILEGE" --permissions="$HOST_PERMISSION"
ipa_cmd privilege-add-permission "$PRIVILEGE" --permissions="$SERVICE_PERMISSION"
ipa_cmd privilege-add-permission "$PRIVILEGE" --permissions="$HOST_ADD_PERMISSION"
ipa_cmd privilege-add-permission "$PRIVILEGE" --permissions="$SERVICE_ADD_PERMISSION"
ipa_cmd role-add "$ROLE" --desc="Workshop administrator scoped to ${STUDENT_DOMAIN}"
ipa_cmd role-add-privilege "$ROLE" --privileges="$PRIVILEGE"
ipa_cmd role-add-member "$ROLE" --groups="$USERS_GROUP"

# Permit the student group to SSH only to the student host group. Sudo grants
# full root on those lab hosts, which is appropriate for this sysadmin workshop.
ipa_cmd hbacrule-add "$HBAC_RULE" --desc="SSH access for ${STUDENT_DOMAIN} users to their lab hosts"
ipa_cmd hbacrule-add-user "$HBAC_RULE" --groups="$USERS_GROUP"
ipa_cmd hbacrule-add-host "$HBAC_RULE" --hostgroups="$HOSTS_GROUP"
ipa_cmd hbacrule-add-service "$HBAC_RULE" --hbacsvcs=sshd
ipa_cmd sudorule-add "$SUDO_RULE" --desc="Full lab-host sudo for ${STUDENT_DOMAIN} users" --cmdcat=all
ipa_cmd sudorule-add-user "$SUDO_RULE" --groups="$USERS_GROUP"
ipa_cmd sudorule-add-host "$SUDO_RULE" --hostgroups="$HOSTS_GROUP"

# Issue the standard IdM service profile only for hosts in this student's
# hostgroup. The authenticated enrolled host requests its own service cert.
ipa_cmd caacl-add "$CA_ACL" --desc="Service certificates for hosts in ${STUDENT_DOMAIN}"
ipa_cmd caacl-add-ca "$CA_ACL" --cas=ipa
ipa_cmd caacl-add-host "$CA_ACL" --hostgroups="$HOSTS_GROUP"
ipa_cmd caacl-add-profile "$CA_ACL" --certprofiles=caIPAserviceCert

cat <<EOF

Created IPA policy objects for ${STUDENT_DOMAIN}.
Add enrolled host entries to ${HOSTS_GROUP} before students use SSH, sudo,
or request host/service certificates. Check all matching CA ACLs before
relying on this CA ACL as an isolation boundary.

Verification guide:
  workshop-infrastructure/ipa-student-subdomains/verify-student-subdomain.adoc
EOF
