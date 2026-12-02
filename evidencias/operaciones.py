"""Pasos de remediación que NO son de IaC: cambian o borran cosas que existían, así que en una cuenta real se ejecutan uno a
uno con la aprobación escrita del cliente (y de la firma) y quedan en el registro de cambios.

En el laboratorio simulado se ejecutan todos con `aprobado=True`. La MFA del usuario root no se puede activar por API: la
activa el dueño de la cuenta desde la consola, así que aquí se deja pendiente a propósito.
"""
from __future__ import annotations

PASOS = [
    ("O1", "Borrar la clave de acceso vieja de ci-deploy (el CI ya asume el rol OIDC)", "Delete ci-deploy's old access key (CI now assumes the OIDC role)"),
    ("O2", "Quitar la política «AdminTodo», borrarla y retirar el usuario ci-deploy", "Detach and delete the “AdminTodo” policy and retire the ci-deploy user"),
    ("O3", "ana.demo registra su dispositivo MFA (acción de la usuaria; simulada con un MFA virtual de moto)", "ana.demo enrolls her MFA device (user action; simulated with a moto virtual MFA)"),
    ("O4", "Retirar la base RDS sin cifrar tras pasar el tráfico a la copia cifrada (con instantánea final)", "Retire the unencrypted RDS after cutover to the encrypted copy (with a final snapshot)"),
    ("O5", "MFA del usuario root: la activa el dueño desde la consola. NO se simula", "Root user MFA: the owner enables it in the console. NOT simulated"),
]


def operar(session, endpoint: str | None, aprobado: bool = False) -> list[dict]:
    if not aprobado:
        raise PermissionError("Cada paso necesita aprobación escrita del cliente: pase aprobado=True solo cuando la tenga.")
    c = lambda s: session.client(s, region_name="us-east-1", endpoint_url=endpoint)  # noqa: E731
    iam, rds = c("iam"), c("rds")
    hechos = []
    for k in iam.list_access_keys(UserName="ci-deploy")["AccessKeyMetadata"]:
        iam.update_access_key(UserName="ci-deploy", AccessKeyId=k["AccessKeyId"], Status="Inactive")
        iam.delete_access_key(UserName="ci-deploy", AccessKeyId=k["AccessKeyId"])
    hechos.append({"paso": "O1", "hecho": True})
    for p in iam.list_attached_user_policies(UserName="ci-deploy")["AttachedPolicies"]:
        iam.detach_user_policy(UserName="ci-deploy", PolicyArn=p["PolicyArn"])
        if p["PolicyName"] == "AdminTodo":
            iam.delete_policy(PolicyArn=p["PolicyArn"])
    iam.delete_user(UserName="ci-deploy")
    hechos.append({"paso": "O2", "hecho": True})
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="ana.demo")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="ana.demo", SerialNumber=mfa, AuthenticationCode1="123456", AuthenticationCode2="654321")
    hechos.append({"paso": "O3", "hecho": True, "nota": "simulado"})
    rds.delete_db_instance(DBInstanceIdentifier="agenda-ceiba-db", SkipFinalSnapshot=False, FinalDBSnapshotIdentifier="agenda-ceiba-db-final")
    hechos.append({"paso": "O4", "hecho": True})
    hechos.append({"paso": "O5", "hecho": False, "nota": "requiere al dueño de la cuenta en la consola"})
    return hechos
