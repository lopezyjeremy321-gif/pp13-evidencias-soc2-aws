"""Catálogo de controles técnicos de AWS mapeados a los Trust Services Criteria (TSC 2017, puntos de enfoque revisados en 2022).

Cada control solo usa operaciones de lectura (ver lectura.py). El mapeo a criterios es la propuesta de este proyecto: el
auditor de la firma CPA decide qué evidencia acepta para cada criterio.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json

from botocore.exceptions import ClientError

PASA, FALLA = "PASS", "FAIL"
TSC = {
    "CC6.1": ("Acceso lógico: identidades, cifrado y protección de la infraestructura", "Logical access: identities, encryption and infrastructure protection"),
    "CC6.3": ("Autorización según funciones y mínimo privilegio", "Role-based authorization and least privilege"),
    "CC6.6": ("Protección del perímetro frente a amenazas externas", "Boundary protection against external threats"),
    "CC6.7": ("Protección de datos en tránsito", "Data protection in transit"),
    "CC7.1": ("Detección de cambios de configuración y vulnerabilidades", "Detection of configuration changes and vulnerabilities"),
    "CC7.2": ("Monitoreo de eventos y anomalías", "Monitoring of events and anomalies"),
    "CC8.1": ("Gestión de cambios (registro de cambios de configuración)", "Change management (configuration change record)"),
    "A1.2": ("Copias de seguridad y recuperación", "Backup and recovery"),
    "C1.1": ("Confidencialidad: datos cifrados en reposo", "Confidentiality: data encrypted at rest"),
}


def _f(recurso, ok, detalle):
    return {"recurso": recurso, "estado": PASA if ok else FALLA, "detalle": detalle}


def _codigo(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


# ---------- IAM ----------
def _resumen(lx):
    return lx.cliente("iam").get_account_summary()["SummaryMap"]


def iam_root_mfa(lx):
    m = _resumen(lx).get("AccountMFAEnabled", 0)
    return [_f("root", m == 1, f"AccountMFAEnabled={m}")]


def iam_root_sin_claves(lx):
    n = _resumen(lx).get("AccountAccessKeysPresent", 0)
    return [_f("root", n == 0, f"AccountAccessKeysPresent={n}")]


def iam_politica_contrasenas(lx):
    try:
        p = lx.cliente("iam").get_account_password_policy()["PasswordPolicy"]
    except ClientError as e:
        if _codigo(e) == "NoSuchEntity":
            return [_f("cuenta", False, "Sin política de contraseñas")]
        raise
    ok = p.get("MinimumPasswordLength", 0) >= 14 and p.get("PasswordReusePrevention", 0) >= 24 and p.get("RequireSymbols") and p.get("RequireNumbers")
    return [_f("cuenta", bool(ok), f"Longitud mínima {p.get('MinimumPasswordLength')}, reutilización {p.get('PasswordReusePrevention')}")]


def informe_credenciales(lx) -> list[dict]:
    iam = lx.cliente("iam")
    iam.generate_credential_report()
    texto = iam.get_credential_report()["Content"].decode()
    return list(csv.DictReader(io.StringIO(texto)))


def iam_consola_mfa(lx):
    out = []
    for u in lx.cliente("iam").list_users()["Users"]:
        n = u["UserName"]
        try:
            lx.cliente("iam").get_login_profile(UserName=n)
        except ClientError as e:
            if _codigo(e) == "NoSuchEntity":
                continue
            raise
        mfa = lx.cliente("iam").list_mfa_devices(UserName=n)["MFADevices"]
        out.append(_f(n, bool(mfa), f"Consola activa; dispositivos MFA: {len(mfa)}"))
    return out or [_f("cuenta", True, "Ningún usuario con consola")]


def iam_claves_rotadas_90d(lx, hoy=None):
    hoy = hoy or dt.datetime.now(dt.timezone.utc)
    out = []
    for u in lx.cliente("iam").list_users()["Users"]:
        for k in lx.cliente("iam").list_access_keys(UserName=u["UserName"])["AccessKeyMetadata"]:
            if k["Status"] != "Active":
                continue
            dias = (hoy - k["CreateDate"]).days
            out.append(_f(f'{u["UserName"]}/{k["AccessKeyId"][-4:]}', dias <= 90, f"Clave activa de {dias} días"))
    return out or [_f("cuenta", True, "Sin claves de acceso activas")]


def _politicas_de(lx, usuario):
    return lx.cliente("iam").list_attached_user_policies(UserName=usuario)["AttachedPolicies"]


def iam_sin_politicas_admin_total(lx):
    iam = lx.cliente("iam")
    out = []
    for p in iam.list_policies(Scope="Local")["Policies"]:
        v = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"]
        doc = json.loads(v) if isinstance(v, str) else v
        st = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
        total = any(s.get("Effect") == "Allow" and s.get("Action") in ("*", ["*"]) and s.get("Resource") in ("*", ["*"]) for s in st)
        if p.get("AttachmentCount", 0) > 0 or total:
            out.append(_f(p["PolicyName"], not (total and p.get("AttachmentCount", 0) > 0), "Permite «*» sobre «*»" if total else "Alcance acotado"))
    return out or [_f("cuenta", True, "Sin políticas propias adjuntas")]


def iam_politicas_por_grupo(lx):
    out = []
    for u in lx.cliente("iam").list_users()["Users"]:
        n = len(_politicas_de(lx, u["UserName"])) + len(lx.cliente("iam").list_user_policies(UserName=u["UserName"])["PolicyNames"])
        out.append(_f(u["UserName"], n == 0, f"{n} políticas directas al usuario"))
    return out or [_f("cuenta", True, "Sin usuarios IAM")]


# ---------- S3 ----------
def s3_cuenta_bloqueo_publico(lx):
    try:
        c = lx.cliente("s3control").get_public_access_block(AccountId=lx.cuenta)["PublicAccessBlockConfiguration"]
        ok = all(c.values())
    except ClientError as e:
        if _codigo(e) != "NoSuchPublicAccessBlockConfiguration":
            raise
        c, ok = {}, False
    return [_f("cuenta", ok, "Bloqueo de acceso público de cuenta: " + ("completo" if ok else "ausente o parcial"))]


def _buckets(lx):
    return [b["Name"] for b in lx.cliente("s3").list_buckets()["Buckets"]]


def bucket_publico(lx, b) -> tuple[bool, str]:
    s3 = lx.cliente("s3")
    try:
        pab = s3.get_public_access_block(Bucket=b)["PublicAccessBlockConfiguration"]
    except ClientError:
        pab = {}
    if lx.pab_cuenta() or (pab.get("IgnorePublicAcls") and pab.get("RestrictPublicBuckets")):
        return False, "bloqueado por el bloqueo de acceso público"
    motivos = []
    for g in s3.get_bucket_acl(Bucket=b)["Grants"]:
        if g["Grantee"].get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers")):
            motivos.append(f"ACL {g['Permission']} para todos")
    try:
        pol = json.loads(s3.get_bucket_policy(Bucket=b)["Policy"])
        for s in pol.get("Statement", []):
            if s.get("Effect") == "Allow" and s.get("Principal") in ("*", {"AWS": "*"}) and not s.get("Condition"):
                motivos.append("política Allow con Principal «*»")
    except ClientError:
        pass
    return bool(motivos), "; ".join(motivos) or "privado"


def s3_bucket_no_publico(lx):
    out = []
    for b in _buckets(lx):
        pub, det = bucket_publico(lx, b)
        out.append(_f(b, not pub, det))
    return out


def s3_cifrado_por_defecto(lx):
    out = []
    for b in _buckets(lx):
        try:
            r = lx.cliente("s3").get_bucket_encryption(Bucket=b)["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
            out.append(_f(b, True, f"Cifrado por defecto {r}"))
        except ClientError:
            out.append(_f(b, False, "Sin cifrado por defecto configurado"))
    return out


def s3_solo_tls(lx):
    out = []
    for b in _buckets(lx):
        ok = False
        try:
            pol = json.loads(lx.cliente("s3").get_bucket_policy(Bucket=b)["Policy"])
            ok = any(s.get("Effect") == "Deny" and s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") in ("false", False) for s in pol.get("Statement", []))
        except ClientError:
            pass
        out.append(_f(b, ok, "Deniega peticiones sin TLS" if ok else "No exige TLS"))
    return out


def s3_versionado(lx):
    out = []
    for b in _buckets(lx):
        st = lx.cliente("s3").get_bucket_versioning(Bucket=b).get("Status", "Desactivado")
        out.append(_f(b, st == "Enabled", f"Versionado: {st}"))
    return out


# ---------- EC2 / red ----------
ADMIN = (22, 3389)


def _abierto(regla):
    return any(r.get("CidrIp") == "0.0.0.0/0" for r in regla.get("IpRanges", [])) or any(r.get("CidrIpv6") == "::/0" for r in regla.get("Ipv6Ranges", []))


def _intencional(sg):
    return any(t["Key"] == "publico-intencional" and t["Value"] == "si" for t in sg.get("Tags", []))


def ec2_sg_sin_puertos_admin_abiertos(lx):
    out = []
    for r in lx.regiones:
        for sg in lx.cliente("ec2", r).describe_security_groups()["SecurityGroups"]:
            malos = [p for p in sg["IpPermissions"] if _abierto(p) and (p["IpProtocol"] == "-1" or any(p.get("FromPort", 0) <= a <= p.get("ToPort", 65535) for a in ADMIN))]
            if sg["IpPermissions"] or malos:
                out.append(_f(f'{r}/{sg["GroupName"]}', not malos, "SSH/RDP abiertos a Internet" if malos else "Sin puertos de administración abiertos"))
    return out or [_f("cuenta", True, "Sin reglas de entrada")]


def ec2_sg_por_defecto_cerrado(lx):
    out = []
    for r in lx.regiones:
        for sg in lx.cliente("ec2", r).describe_security_groups(Filters=[{"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]:
            n = len(sg["IpPermissions"]) + len(sg.get("IpPermissionsEgress", []))
            out.append(_f(f'{r}/{sg["GroupId"]}', n == 0, f"{n} reglas en el grupo por defecto"))
    return out


def ec2_ebs_cifrado_por_defecto(lx):
    return [_f(r, lx.cliente("ec2", r).get_ebs_encryption_by_default()["EbsEncryptionByDefault"], "Cifrado EBS por defecto") for r in lx.regiones]


def recursos_publicos(lx) -> list[dict]:
    """Recursos expuestos a Internet SIN la etiqueta publico-intencional=si (criterio de aceptación: 0 tras endurecer)."""
    out = []
    for b in _buckets(lx):
        pub, det = bucket_publico(lx, b)
        if pub:
            out.append({"tipo": "s3", "recurso": b, "detalle": det})
    for r in lx.regiones:
        for sg in lx.cliente("ec2", r).describe_security_groups()["SecurityGroups"]:
            if any(_abierto(p) for p in sg["IpPermissions"]) and not _intencional(sg):
                out.append({"tipo": "security-group", "recurso": f'{r}/{sg["GroupName"]}', "detalle": "entrada desde 0.0.0.0/0"})
        for d in lx.cliente("rds", r).describe_db_instances()["DBInstances"]:
            if d.get("PubliclyAccessible"):
                out.append({"tipo": "rds", "recurso": f'{r}/{d["DBInstanceIdentifier"]}', "detalle": "PubliclyAccessible=true"})
    return out


def recursos_publicos_intencionales(lx) -> list[str]:
    return [f'{r}/{sg["GroupName"]}' for r in lx.regiones for sg in lx.cliente("ec2", r).describe_security_groups()["SecurityGroups"]
            if any(_abierto(p) for p in sg["IpPermissions"]) and _intencional(sg)]


# ---------- RDS ----------
def _dbs(lx):
    return [(r, d) for r in lx.regiones for d in lx.cliente("rds", r).describe_db_instances()["DBInstances"]]


def rds_cifrado(lx):
    return [_f(f'{r}/{d["DBInstanceIdentifier"]}', d.get("StorageEncrypted", False), f'StorageEncrypted={d.get("StorageEncrypted")}') for r, d in _dbs(lx)] or [_f("cuenta", True, "Sin RDS")]


def rds_no_publico(lx):
    return [_f(f'{r}/{d["DBInstanceIdentifier"]}', not d.get("PubliclyAccessible"), f'PubliclyAccessible={d.get("PubliclyAccessible")}') for r, d in _dbs(lx)] or [_f("cuenta", True, "Sin RDS")]


def rds_copias_7_dias(lx):
    return [_f(f'{r}/{d["DBInstanceIdentifier"]}', d.get("BackupRetentionPeriod", 0) >= 7, f'Retención {d.get("BackupRetentionPeriod", 0)} días') for r, d in _dbs(lx)] or [_f("cuenta", True, "Sin RDS")]


# ---------- KMS ----------
def kms_rotacion(lx):
    out = []
    for r in lx.regiones:
        k = lx.cliente("kms", r)
        for key in k.list_keys()["Keys"]:
            m = k.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
            if m.get("KeyManager") != "CUSTOMER" or m.get("KeyState") != "Enabled" or m.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
                continue
            rot = k.get_key_rotation_status(KeyId=key["KeyId"])["KeyRotationEnabled"]
            out.append(_f(f'{r}/{m.get("Description") or key["KeyId"]}', rot, f"Rotación anual: {'sí' if rot else 'no'}"))
    return out or [_f("cuenta", True, "Sin claves KMS del cliente")]


# ---------- Registro y monitoreo ----------
def _trails(lx):
    return lx.cliente("cloudtrail").describe_trails(includeShadowTrails=False)["trailList"]


def cloudtrail_multirregion(lx):
    buenos = []
    for t in _trails(lx):
        if t.get("IsMultiRegionTrail") and lx.cliente("cloudtrail").get_trail_status(Name=t["TrailARN"]).get("IsLogging"):
            buenos.append(t["Name"])
    return [_f("cuenta", bool(buenos), f"Rastros multirregión registrando: {', '.join(buenos) or 'ninguno'}")]


def cloudtrail_validacion_archivos(lx):
    ts = _trails(lx)
    return [_f(t["Name"], bool(t.get("LogFileValidationEnabled")), "Validación de integridad de registros") for t in ts] or [_f("cuenta", False, "Sin rastros de CloudTrail")]


def guardduty_activo(lx):
    out = []
    for r in lx.regiones:
        g = lx.cliente("guardduty", r)
        ids = g.list_detectors()["DetectorIds"]
        ok = any(g.get_detector(DetectorId=i)["Status"] == "ENABLED" for i in ids)
        out.append(_f(r, ok, f"{len(ids)} detectores"))
    return out


def config_grabando(lx):
    out = []
    for r in lx.regiones:
        st = lx.cliente("config", r).describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
        out.append(_f(r, any(s.get("recording") for s in st), f"{len(st)} grabadores"))
    return out


def securityhub_activo(lx):
    out = []
    for r in lx.regiones:
        try:
            lx.cliente("securityhub", r).describe_hub()
            out.append(_f(r, True, "Security Hub activo"))
        except ClientError as e:
            if _codigo(e) not in ("InvalidAccessException", "ResourceNotFoundException"):
                raise
            out.append(_f(r, False, "Cuenta no suscrita a Security Hub"))
    return out


def backup_plan(lx):
    planes = lx.cliente("backup").list_backup_plans()["BackupPlansList"]
    return [_f("us-east-1", bool(planes), f"{len(planes)} planes de AWS Backup")]


# id, función, criterios TSC, severidad, título ES, título EN
CONTROLES = [
    ("iam_root_mfa", iam_root_mfa, ["CC6.1"], "crítica", "El usuario root tiene MFA", "Root user has MFA"),
    ("iam_root_sin_claves", iam_root_sin_claves, ["CC6.1"], "crítica", "El usuario root no tiene claves de acceso", "Root user has no access keys"),
    ("iam_politica_contrasenas", iam_politica_contrasenas, ["CC6.1"], "media", "Política de contraseñas fuerte (≥14, sin reutilizar 24)", "Strong password policy (≥14, 24 reuse prevention)"),
    ("iam_consola_mfa", iam_consola_mfa, ["CC6.1"], "alta", "Todo usuario con consola tiene MFA", "Every console user has MFA"),
    ("iam_claves_rotadas_90d", iam_claves_rotadas_90d, ["CC6.1"], "media", "Claves de acceso activas de 90 días o menos", "Active access keys are 90 days old or less"),
    ("iam_sin_politicas_admin_total", iam_sin_politicas_admin_total, ["CC6.3"], "alta", "Ninguna política propia adjunta concede «*» sobre «*»", "No attached custom policy grants “*” on “*”"),
    ("iam_politicas_por_grupo", iam_politicas_por_grupo, ["CC6.3"], "baja", "Los permisos se dan por grupo o rol, no al usuario", "Permissions go through groups or roles, not users"),
    ("s3_cuenta_bloqueo_publico", s3_cuenta_bloqueo_publico, ["CC6.1", "CC6.6"], "alta", "Bloqueo de acceso público de S3 en la cuenta", "Account-level S3 Block Public Access"),
    ("s3_bucket_no_publico", s3_bucket_no_publico, ["CC6.1", "CC6.6"], "crítica", "Ningún bucket es público", "No bucket is public"),
    ("s3_cifrado_por_defecto", s3_cifrado_por_defecto, ["CC6.1", "C1.1"], "media", "Buckets con cifrado por defecto", "Buckets have default encryption"),
    ("s3_solo_tls", s3_solo_tls, ["CC6.7"], "media", "Buckets que rechazan peticiones sin TLS", "Buckets deny non-TLS requests"),
    ("s3_versionado", s3_versionado, ["A1.2"], "baja", "Buckets con versionado", "Buckets have versioning"),
    ("ec2_sg_sin_puertos_admin_abiertos", ec2_sg_sin_puertos_admin_abiertos, ["CC6.6"], "alta", "SSH y RDP no están abiertos a Internet", "SSH and RDP are not open to the Internet"),
    ("ec2_sg_por_defecto_cerrado", ec2_sg_por_defecto_cerrado, ["CC6.6"], "baja", "El grupo de seguridad por defecto no tiene reglas", "Default security group has no rules"),
    ("ec2_ebs_cifrado_por_defecto", ec2_ebs_cifrado_por_defecto, ["CC6.1", "C1.1"], "media", "Cifrado de EBS por defecto en cada región", "EBS encryption by default in every region"),
    ("rds_cifrado", rds_cifrado, ["CC6.1", "C1.1"], "alta", "Bases de datos RDS cifradas", "RDS databases are encrypted"),
    ("rds_no_publico", rds_no_publico, ["CC6.6"], "crítica", "Bases de datos RDS no accesibles desde Internet", "RDS databases are not publicly accessible"),
    ("rds_copias_7_dias", rds_copias_7_dias, ["A1.2"], "media", "Copias automáticas de RDS de 7 días o más", "RDS automated backups kept 7 days or more"),
    ("kms_rotacion", kms_rotacion, ["CC6.1"], "baja", "Claves KMS del cliente con rotación anual", "Customer KMS keys rotate yearly"),
    ("cloudtrail_multirregion", cloudtrail_multirregion, ["CC7.2", "CC8.1"], "crítica", "CloudTrail multirregión registrando", "Multi-region CloudTrail is logging"),
    ("cloudtrail_validacion_archivos", cloudtrail_validacion_archivos, ["CC7.2"], "media", "Validación de integridad de los registros de CloudTrail", "CloudTrail log file validation"),
    ("guardduty_activo", guardduty_activo, ["CC7.2"], "alta", "GuardDuty activo en cada región", "GuardDuty enabled in every region"),
    ("config_grabando", config_grabando, ["CC7.1", "CC8.1"], "alta", "AWS Config grabando en cada región", "AWS Config recording in every region"),
    ("securityhub_activo", securityhub_activo, ["CC7.1"], "media", "Security Hub activo en cada región", "Security Hub enabled in every region"),
    ("backup_plan", backup_plan, ["A1.2"], "media", "Hay un plan de AWS Backup", "An AWS Backup plan exists"),
]
