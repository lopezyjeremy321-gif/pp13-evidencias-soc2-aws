"""Sesión de SOLO LECTURA: cualquier llamada a la API de AWS que no sea de lectura se bloquea antes de salir del equipo.

El recolector solo necesita los permisos de las políticas administradas SecurityAudit y ViewOnlyAccess. Además de pedir un rol
de solo lectura al cliente, este guardia garantiza en el propio código que el recolector no puede cambiar nada aunque el rol
tuviera más permisos de la cuenta.
"""
from __future__ import annotations

import re

import boto3
from urllib.parse import urlsplit, urlunsplit


def sin_prefijo_cuenta(cliente, endpoint: str):
    """Solo para la simulación: S3 Control antepone el ID de cuenta al host (123456789012.127.0.0.1), que no resuelve.
    Se devuelve la petición al host del endpoint. En AWS real no se usa."""
    host = urlsplit(endpoint).netloc

    def _reescribir(request=None, **_):
        u = urlsplit(request.url)
        request.url = urlunsplit((u.scheme, host, u.path, u.query, u.fragment))

    cliente.meta.events.register("before-send.s3-control.*", _reescribir)
    return cliente

# Prefijos de operaciones de lectura. GenerateCredentialReport solo genera el informe de credenciales de IAM (lo permite
# la política SecurityAudit) y no cambia ninguna configuración.
PERMITIDAS = re.compile(r"^(Get|List|Describe|Head|Lookup|Search|BatchGet)[A-Z]|^GenerateCredentialReport$")


class EscrituraBloqueada(RuntimeError):
    """Se intentó una operación que no es de lectura con la sesión del recolector."""


def _guardia(event_name: str = "", **_):
    # event_name = "before-call.<servicio>.<Operacion>"
    op = event_name.rsplit(".", 1)[-1]
    if not PERMITIDAS.match(op):
        raise EscrituraBloqueada(f"Operación bloqueada por el modo solo lectura: {op}")


def es_lectura(operacion: str) -> bool:
    return bool(PERMITIDAS.match(operacion))


class Lector:
    """Crea clientes boto3 protegidos. `endpoint` apunta a la simulación (moto); en una cuenta real se deja en None."""

    def __init__(self, session: boto3.Session | None = None, endpoint: str | None = None, regiones=("us-east-1", "us-west-2")):
        self.session = session or boto3.Session()
        self.session.events.register("before-call.*.*", _guardia)
        self.endpoint = endpoint
        self.regiones = list(regiones)
        self.llamadas: list[str] = []
        self.session.events.register("before-call.*.*", self._contar)
        self._cache: dict = {}

    def _contar(self, event_name: str = "", **_):
        self.llamadas.append(event_name.split(".", 1)[1])

    @property
    def cuenta(self) -> str:
        if "cuenta" not in self._cache:
            self._cache["cuenta"] = self.cliente("sts").get_caller_identity()["Account"]
        return self._cache["cuenta"]

    def pab_cuenta(self) -> bool:
        """¿El bloqueo de acceso público de S3 está completo a nivel de cuenta?"""
        if "pab" not in self._cache:
            try:
                c = self.cliente("s3control").get_public_access_block(AccountId=self.cuenta)["PublicAccessBlockConfiguration"]
                self._cache["pab"] = all(c.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
            except Exception:  # noqa: BLE001 — sin configuración = no hay bloqueo
                self._cache["pab"] = False
        return self._cache["pab"]

    def cliente(self, servicio: str, region: str = "us-east-1"):
        clave = (servicio, region)
        if clave not in self._cache:
            cli = self.session.client(servicio, region_name=region, endpoint_url=self.endpoint)
            self._cache[clave] = sin_prefijo_cuenta(cli, self.endpoint) if self.endpoint and servicio == "s3control" else cli
        return self._cache[clave]
