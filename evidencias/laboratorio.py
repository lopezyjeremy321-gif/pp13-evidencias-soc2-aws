"""Cuenta de laboratorio SIMULADA «Agenda Ceiba (demo)»: siembra configuraciones buenas y malas en moto (nunca en AWS real).

Cada fallo sembrado declara qué controles deben detectarlo; `verificacion/laboratorio.json` compara lo sembrado con lo
detectado. Todo es ficticio: cuenta 123456789012 de moto, nombres terminados en «-demo».
"""
from __future__ import annotations

import datetime as dt
import json

CUENTA = "123456789012"  # cuenta ficticia que usa moto
REGIONES = ("us-east-1", "us-west-2")
BUCKET_MALO = "agenda-ceiba-adjuntos-demo"
BUCKET_BUENO = "agenda-ceiba-registros-demo"

# (id, descripción ES, descripción EN, controles que deben detectarlo)
SEMBRADOS = [
    ("S01", "Root sin MFA", "Root user without MFA", ["iam_root_mfa"]),
    ("S02", "Sin política de contraseñas", "No password policy", ["iam_politica_contrasenas"]),
    ("S03", "Usuaria con consola y sin MFA (ana.demo)", "Console user without MFA (ana.demo)", ["iam_consola_mfa"]),
    ("S04", "Clave de acceso de 400 días (ci-deploy)", "400-day-old access key (ci-deploy)", ["iam_claves_rotadas_90d"]),
    ("S05", "Política «*:*» adjunta directamente a un usuario", "“*:*” policy attached directly to a user", ["iam_sin_politicas_admin_total", "iam_politicas_por_grupo"]),
    ("S06", f"Bucket {BUCKET_MALO} público por política y ACL", f"Bucket {BUCKET_MALO} public via policy and ACL", ["s3_bucket_no_publico"]),
    ("S07", f"Bucket {BUCKET_MALO} sin cifrado, sin TLS obligatorio y sin versionado", f"Bucket {BUCKET_MALO} without encryption, TLS-only policy or versioning",
     ["s3_cifrado_por_defecto", "s3_solo_tls", "s3_versionado"]),
    ("S08", "Cuenta sin bloqueo de acceso público de S3", "No account-level S3 Block Public Access", ["s3_cuenta_bloqueo_publico"]),
    ("S09", "Grupo de seguridad con SSH y RDP abiertos a 0.0.0.0/0", "Security group with SSH and RDP open to 0.0.0.0/0", ["ec2_sg_sin_puertos_admin_abiertos"]),
    ("S10", "Grupo de seguridad por defecto con reglas", "Default security group with rules", ["ec2_sg_por_defecto_cerrado"]),
    ("S11", "EBS sin cifrado por defecto en las dos regiones", "EBS default encryption off in both regions", ["ec2_ebs_cifrado_por_defecto"]),
    ("S12", "RDS sin cifrar, público y sin copias automáticas", "RDS unencrypted, public and without automated backups", ["rds_cifrado", "rds_no_publico", "rds_copias_7_dias"]),
    ("S13", "Clave KMS sin rotación", "KMS key without rotation", ["kms_rotacion"]),
    ("S14", "Sin CloudTrail", "No CloudTrail", ["cloudtrail_multirregion", "cloudtrail_validacion_archivos"]),
    ("S15", "Sin GuardDuty", "No GuardDuty", ["guardduty_activo"]),
    ("S16", "Sin AWS Config", "No AWS Config", ["config_grabando"]),
    ("S17", "Sin Security Hub", "No Security Hub", ["securityhub_activo"]),
    ("S18", "Sin plan de AWS Backup", "No AWS Backup plan", ["backup_plan"]),
]

# Configuraciones BUENAS sembradas a propósito: no deben generar hallazgos (control de falsos positivos).
BUENAS = [
    ("B01", f"Bucket {BUCKET_BUENO} privado, cifrado, versionado y con TLS obligatorio", f"Bucket {BUCKET_BUENO} private, encrypted, versioned, TLS-only"),
    ("B02", "Grupo de seguridad web con 443 abierto, marcado publico-intencional=si", "Web security group with 443 open, tagged publico-intencional=si"),
    ("B03", "Root sin claves de acceso", "Root has no access keys"),
]


def politica_tls(bucket: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "SoloTLS", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"], "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})


def sembrar(session, endpoint: str | None, hoy: dt.datetime | None = None) -> dict:
    """Crea la cuenta con fallos. `session` NO es la del recolector (esta sí escribe). Devuelve ids útiles."""
    c = lambda s, r="us-east-1": session.client(s, region_name=r, endpoint_url=endpoint)  # noqa: E731
    iam, s3, ec2, rds, kms = c("iam"), c("s3"), c("ec2"), c("rds"), c("kms")

    # IAM
    iam.create_user(UserName="ana.demo")
    iam.create_login_profile(UserName="ana.demo", Password="Demo-solo-laboratorio-1!")
    iam.create_user(UserName="ci-deploy")
    clave = iam.create_access_key(UserName="ci-deploy")["AccessKey"]["AccessKeyId"]
    pol = iam.create_policy(PolicyName="AdminTodo", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    iam.attach_user_policy(UserName="ci-deploy", PolicyArn=pol["Policy"]["Arn"])

    # S3: uno malo y uno bueno
    s3.create_bucket(Bucket=BUCKET_MALO)
    s3.put_bucket_acl(Bucket=BUCKET_MALO, ACL="public-read")
    s3.put_bucket_policy(Bucket=BUCKET_MALO, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "LecturaPublica", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{BUCKET_MALO}/*"}]}))
    s3.put_object(Bucket=BUCKET_MALO, Key="citas/ejemplo-demo.txt", Body=b"Cita ficticia (demo)")
    s3.create_bucket(Bucket=BUCKET_BUENO)
    s3.put_public_access_block(Bucket=BUCKET_BUENO, PublicAccessBlockConfiguration={k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    s3.put_bucket_encryption(Bucket=BUCKET_BUENO, ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]})
    s3.put_bucket_versioning(Bucket=BUCKET_BUENO, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=BUCKET_BUENO, Policy=politica_tls(BUCKET_BUENO))

    # Red
    vpc = ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
    sg_admin = ec2.create_security_group(GroupName="agenda-ceiba-admin", Description="Acceso admin (demo)", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_admin, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]} for p in (22, 3389)])
    sg_web = ec2.create_security_group(GroupName="agenda-ceiba-web", Description="Web publica (demo)", VpcId=vpc,
                                       TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "publico-intencional", "Value": "si"}]}])["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_web, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    sg_def = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["default"]}, {"Name": "vpc-id", "Values": [vpc]}])["SecurityGroups"][0]
    if not sg_def.get("IpPermissions"):
        # La VPC por defecto de AWS trae una regla de entrada que se referencia a sí misma; moto no la crea, así que la añadimos.
        ec2.authorize_security_group_ingress(GroupId=sg_def["GroupId"], IpPermissions=[{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": sg_def["GroupId"]}]}])

    # Base de datos
    rds.create_db_instance(DBInstanceIdentifier="agenda-ceiba-db", DBInstanceClass="db.t3.micro", Engine="postgres", MasterUsername="ceiba",
                           MasterUserPassword="Demo-solo-laboratorio-1", AllocatedStorage=20, StorageEncrypted=False, PubliclyAccessible=True, BackupRetentionPeriod=0)

    # KMS sin rotación
    kid = kms.create_key(Description="agenda-ceiba-app (demo)")["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/agenda-ceiba-app", TargetKeyId=kid)

    # Clave vieja: moto no deja fechar claves en el pasado por la API, así que se ajusta su estado interno (solo en simulación).
    _envejecer_clave("ci-deploy", (hoy or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(days=400))
    return {"vpc": vpc, "sg_admin": sg_admin, "sg_web": sg_web, "sg_default": sg_def["GroupId"], "clave_vieja": clave, "kms": kid, "politica_admin": pol["Policy"]["Arn"]}


def _envejecer_clave(usuario, fecha):
    # Funciona con mock_aws y con ThreadedMotoServer: los dos usan los backends de moto de este mismo proceso.
    from moto.iam.models import iam_backends
    for k in iam_backends[CUENTA]["global"].users[usuario].access_keys:
        k.create_date = fecha.replace(tzinfo=None)
