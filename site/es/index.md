---
title: "Evidencias SOC 2 en AWS para firmas CPA | Jeiperd"
description: "Herramienta de solo lectura: revisa 25 controles de AWS mapeados a SOC 2, endurece con OpenTofu y genera evidencias fechadas. Vea cómo subcontratarla."
url: "https://pp13-evidencias-soc2-aws.vercel.app/es/evidencias-soc2/"
lang: "es"
updated: "2026-12-04"
---

## Para quién es

Firmas CPA pequeñas y consultoras vCISO que preparan a un cliente para la auditoría SOC 2. La firma conserva el cliente y la auditoría; yo hago el trabajo técnico en AWS como subcontratista, con la marca de la firma y un rol de solo lectura que crea el cliente. Solo la firma CPA emite el informe SOC 2.

[Cómo funciona la subcontratación](https://n12-soc2-subcontratista.vercel.app/es/preparacion-soc2/)

## Qué se sembró y qué se encontró

La cuenta de laboratorio «Agenda Ceiba (demo)» se sembró con 18 configuraciones erróneas y 3 correctas (para cazar falsos positivos). Cada fallo sembrado indica qué controles deben detectarlo.

Qué se sembró y qué se encontró
| # | Fallo sembrado | Controles | Detectado |
| S01 | Root sin MFA | `iam_root_mfa` | sí |
| S02 | Sin política de contraseñas | `iam_politica_contrasenas` | sí |
| S03 | Usuaria con consola y sin MFA (ana.demo) | `iam_consola_mfa` | sí |
| S04 | Clave de acceso de 400 días (ci-deploy) | `iam_claves_rotadas_90d` | sí |
| S05 | Política «*:*» adjunta directamente a un usuario | `iam_sin_politicas_admin_total` `iam_politicas_por_grupo` | sí |
| S06 | Bucket agenda-ceiba-adjuntos-demo público por política y ACL | `s3_bucket_no_publico` | sí |
| S07 | Bucket agenda-ceiba-adjuntos-demo sin cifrado, sin TLS obligatorio y sin versionado | `s3_cifrado_por_defecto` `s3_solo_tls` `s3_versionado` | sí |
| S08 | Cuenta sin bloqueo de acceso público de S3 | `s3_cuenta_bloqueo_publico` | sí |
| S09 | Grupo de seguridad con SSH y RDP abiertos a 0.0.0.0/0 | `ec2_sg_sin_puertos_admin_abiertos` | sí |
| S10 | Grupo de seguridad por defecto con reglas | `ec2_sg_por_defecto_cerrado` | sí |
| S11 | EBS sin cifrado por defecto en las dos regiones | `ec2_ebs_cifrado_por_defecto` | sí |
| S12 | RDS sin cifrar, público y sin copias automáticas | `rds_cifrado` `rds_no_publico` `rds_copias_7_dias` | sí |
| S13 | Clave KMS sin rotación | `kms_rotacion` | sí |
| S14 | Sin CloudTrail | `cloudtrail_multirregion` `cloudtrail_validacion_archivos` | sí |
| S15 | Sin GuardDuty | `guardduty_activo` | sí |
| S16 | Sin AWS Config | `config_grabando` | sí |
| S17 | Sin Security Hub | `securityhub_activo` | sí |
| S18 | Sin plan de AWS Backup | `backup_plan` | sí |

### Configuraciones correctas (no deben dar hallazgos)

- B01 · Bucket agenda-ceiba-registros-demo privado, cifrado, versionado y con TLS obligatorio: **sin falso positivo**
- B02 · Grupo de seguridad web con 443 abierto, marcado publico-intencional=si: **sin falso positivo**
- B03 · Root sin claves de acceso: **sin falso positivo**

## Explore las evidencias

Filtre por criterio y cambie entre antes y después del endurecimiento. Las cifras salen de los mismos archivos de evidencia que puede descargar abajo.

## Cómo funciona

- Siembra: la cuenta simulada empieza con buckets públicos, sin CloudTrail, sin MFA, una clave de 400 días, SSH y RDP abiertos a Internet y una base de datos pública sin cifrar.
- Recolección «antes»: 25 controles con una sesión boto3 que bloquea en el código cualquier llamada que no sea de lectura (solo Get/List/Describe). 85 llamadas a la API, todas de lectura.
- Endurecimiento con OpenTofu: un módulo (cuenta y dos regiones) que se aplica por pull request. En el laboratorio: 47 recursos en el estado; 2 recursos existentes importados en vez de recreados.
- Operaciones con aprobación escrita: borrar la clave vieja, retirar el usuario con permisos totales, la usuaria registra su MFA, retirar la base sin cifrar tras el cambio. La MFA del root la activa el dueño de la cuenta.
- Recolección «después» y entrega de la carpeta: resultado por control, datos crudos de la API, CSV de revisión trimestral de accesos para que el dueño lo firme, un CSV para subir como evidencia a Vanta o Drata, un informe con la marca de la firma y un manifiesto SHA-256.

## Límites, dichos claro

- Todo corrió contra moto, un AWS simulado. Una cuenta real mostrará cosas que la simulación no puede: costos, latencia, ajustes de la organización.
- Cuatro pasos que la IaC hace en una cuenta real se aplicaron en el laboratorio con boto3 porque el proveedor y moto no se entienden (listados en el repo con el motivo). Después los controles comprobaron el resultado igual que el resto.
- La MFA del root no se puede activar por API: sigue fallando hasta que el dueño la active en la consola. Por eso «después» no llega al 100 %.
- La exportación CSV es un archivo genérico para subir como evidencia, no una integración nativa con Vanta o Drata.
- No se usó Steampipe: no tiene versión nativa para Windows y su plugin de AWS necesitaría su propia configuración de endpoints contra moto. Queda documentado en el repo.

- C1 · Bloqueo de acceso público de S3 en la cuenta (S3 Control usa el host <cuenta>.127.0.0.1, que no resuelve)
- C2 · CloudTrail multirregión con validación (moto no enruta la cabecera del SDK de Go: 404)
- C3 · Security Hub en las dos regiones (moto no implementa UpdateSecurityHubConfiguration)
- C4 · Restaurar RDS desde la copia cifrada que creó la IaC (el proveedor se queda esperando contra moto)

Contraste independiente: prowlercloud/prowler:5.53.0 (imagen oficial de Docker, marco soc2_aws) contra la misma simulación. Antes: 11 hallazgos PASS y 47 FAIL (19 % PASS). Después: 40 PASS y 33 FAIL (55 % PASS). Prowler mira más cosas que este recolector: los 28 checks que siguen fallando (alarmas de CloudWatch, NACL abiertas, registro de acceso a S3, Object Lock…) son la lista para la siguiente iteración, no se esconden.

## Cómo correrlo contra una cuenta real (solo lectura)

- El cliente despliega iac/rol-auditor/rol-auditor.yaml: un rol con las políticas administradas SecurityAudit y ViewOnlyAccess de AWS, ExternalId y MFA obligatoria.
- Se ejecuta: python -m evidencias.recolector --perfil cliente-auditor --firma "Nombre de la firma" --salida salida/
- Ejecución semanal: docs/ci/evidencias-semanales.yml (GitHub Actions con OIDC, sin claves de larga duración).

## Descargas

- [Informe de muestra con marca (después)](https://pp13-evidencias-soc2-aws.vercel.app/muestras/despues/informe-es.html)
- [Informe de muestra (antes)](https://pp13-evidencias-soc2-aws.vercel.app/muestras/antes/informe-es.html)
- [CSV para subir como evidencia a Vanta/Drata](https://pp13-evidencias-soc2-aws.vercel.app/muestras/despues/export-plataforma.csv)
- [Revisión trimestral de accesos (CSV)](https://pp13-evidencias-soc2-aws.vercel.app/muestras/despues/revision-accesos.csv)
- [Manifiesto SHA-256](https://pp13-evidencias-soc2-aws.vercel.app/muestras/despues/manifiesto.json)
- [Rol de auditor de solo lectura (CloudFormation)](https://pp13-evidencias-soc2-aws.vercel.app/iac/rol-auditor.yaml)

### Plantillas de políticas (ES/EN), cada una enlazada a sus controles

- [Control de acceso](https://pp13-evidencias-soc2-aws.vercel.app/politicas/es/01-control-de-acceso.md)
- [Registro y monitoreo](https://pp13-evidencias-soc2-aws.vercel.app/politicas/es/02-registro-y-monitoreo.md)
- [Gestión de cambios](https://pp13-evidencias-soc2-aws.vercel.app/politicas/es/03-gestion-de-cambios.md)
- [Copias y recuperación](https://pp13-evidencias-soc2-aws.vercel.app/politicas/es/04-copias-y-recuperacion.md)
- [Cifrado y red](https://pp13-evidencias-soc2-aws.vercel.app/politicas/es/05-cifrado-y-red.md)

## Para firmas CPA y consultoras vCISO

Trabajo como subcontratista con una tarifa acordada con la firma. No le vendo directamente a sus clientes.

[Cómo funciona la subcontratación](https://n12-soc2-subcontratista.vercel.app/es/preparacion-soc2/)[Agendar 15 minutos](https://cal.com/viralclip-studio/15min)

[jeremy@jeiperdservices.com](mailto:jeremy@jeiperdservices.com)

## Preguntas frecuentes

### ¿Qué son los Trust Services Criteria de SOC 2?

Son los criterios del AICPA contra los que se mide un examen SOC 2, agrupados en seguridad, disponibilidad, integridad del procesamiento, confidencialidad y privacidad. Seguridad, los criterios comunes con prefijo CC, siempre entra.

### ¿Qué cubre el criterio CC6.1 de SOC 2 en AWS?

CC6.1 trata de la seguridad del acceso lógico. Aquí lo evidencian el MFA del root y que no tenga claves, la política de contraseñas, el MFA de usuarios de consola, la edad de las claves, el bloqueo de acceso público, el cifrado por defecto y la rotación KMS.

### ¿Qué significa CC6.6 para una cuenta de AWS?

CC6.6 cubre la protección frente a amenazas de fuera del límite del sistema. El recolector revisa que SSH y RDP no estén abiertos a Internet, que el grupo de seguridad por defecto no tenga reglas y que RDS y los buckets no sean públicos.

### ¿Qué revisiones de AWS respaldan el criterio CC7.2 de SOC 2?

CC7.2 trata del monitoreo de anomalías y eventos de seguridad. El recolector revisa un CloudTrail multirregión que esté registrando, la validación de los archivos de CloudTrail y GuardDuty activo en cada región.

### ¿Qué revisa el criterio de disponibilidad A1.2 en este recolector?

A1.2 se relaciona con copias y recuperación. El recolector revisa el versionado de S3, que las copias automáticas de RDS se guarden 7 días o más y que exista un plan de AWS Backup.

### ¿Cómo se revisa CC6.7 en los buckets de S3?

CC6.7 se refiere a proteger los datos en tránsito. El recolector revisa que cada bucket rechace las peticiones que no usan TLS.

### ¿Qué servicios de AWS aportan evidencia para CC7.1?

AWS Config grabando y Security Hub activo en cada región, que ayudan a detectar cambios de configuración y debilidades conocidas.

### ¿Qué controles se asocian a CC8.1 y a C1.1?

CC8.1, gestión de cambios, se apoya en CloudTrail multirregión y AWS Config. C1.1, confidencialidad, se apoya en el cifrado por defecto de S3, EBS y RDS.

### ¿Qué es la cuenta de laboratorio «Agenda Ceiba (demo)»?

Una empresa ficticia simulada en moto con un ID de cuenta falso y dos regiones, us-east-1 y us-west-2, sembrada con 18 configuraciones incorrectas y 3 correctas.

### ¿Qué es moto y por qué se usó en lugar de una cuenta real de AWS?

Moto es una biblioteca de Python de código abierto (Apache-2.0) que simula las API de AWS en local. Permitió medir la detección y el endurecimiento de forma repetible sin crear una cuenta de AWS.

### ¿Cuántas de las configuraciones incorrectas sembradas detectó el recolector?

Detectó las 18 fallas sembradas, y las 3 configuraciones correctas no dieron ningún falso positivo.

### ¿Por qué sembrar configuraciones correctas en un laboratorio de SOC 2?

Para detectar falsos positivos: un bucket privado, cifrado, versionado y solo TLS, un grupo de seguridad web con el 443 abierto a propósito y un root sin claves no deben dar hallazgos.

### ¿Cómo trata un grupo de seguridad abierto a Internet a propósito?

Un grupo web con el puerto 443 abierto y la etiqueta publico-intencional=si no dio hallazgo, mientras que SSH o RDP abiertos a 0.0.0.0/0 siempre son hallazgo.

### ¿Por qué el resultado final es 96 % y no 100 %?

El MFA del usuario root no se puede activar por API. Ese control sigue fallando a propósito hasta que el dueño de la cuenta lo active en la consola.

### ¿Cuántos controles pasaban antes y después del endurecimiento?

1 de 25 antes (4 %) y 24 de 25 después (96 %), en la cuenta simulada.

### ¿Cuántos recursos públicos no intencionados quedaron tras el endurecimiento?

Ninguno: los recursos públicos no intencionados pasaron de 3 a 0 en el laboratorio, y el grupo web público a propósito quedó tal como estaba etiquetado.

### ¿Cómo salió el escaneo SOC 2 de Prowler sobre la misma simulación?

Prowler 5.53.0, ejecutado desde su imagen oficial de Docker con el marco soc2_aws, pasó de 11 PASS y 47 FAIL (19 %) a 40 PASS y 33 FAIL (55 %).

### ¿Por qué Prowler sigue mostrando fallas después del endurecimiento?

Prowler revisa más que estos 25 controles. Los 28 checks que siguen fallando, como alarmas de CloudWatch, NACL abiertas, registro de acceso a S3 y Object Lock, son el pendiente de la siguiente iteración, no se esconden.

### ¿Por qué Prowler reportó al principio miles de hallazgos de instantáneas?

Las AMI de ejemplo de moto generaban unos 5.500 hallazgos de instantáneas que no eran de la cuenta. Desactivar las AMI por defecto de moto quitó ese ruido.

### ¿Por qué no se usó Steampipe en este proyecto?

No tiene versión nativa para Windows y su plugin de AWS necesitaría configurar sus propios endpoints contra moto. Prowler ya daba el contraste independiente.

### ¿Qué pasos se aplicaron con boto3 en vez de OpenTofu en el laboratorio?

Cuatro: el bloqueo de acceso público de S3 en la cuenta, CloudTrail multirregión con validación, Security Hub en las dos regiones y restaurar RDS desde la copia cifrada, porque el proveedor y moto no se llevan bien. En una cuenta real lo hace la IaC.

### ¿Cuánto cuesta ejecutar el laboratorio de AWS?

US$0, porque es simulado. El costo en una cuenta real no se midió; servicios como CloudTrail, GuardDuty, Config, Security Hub, KMS, AWS Backup y el almacenamiento S3 son los que generarían cargos.

### ¿Cuántas llamadas a la API de AWS hace una recolección de evidencias?

En el laboratorio, 85 llamadas por corrida, todas de solo lectura.

### ¿Qué problemas de IAM se sembraron en la cuenta simulada?

Root sin MFA, sin política de contraseñas, un usuario de consola sin MFA, una clave de acceso de 400 días y una política que concede todas las acciones sobre todos los recursos adjunta directamente a un usuario.

### ¿Qué configuraciones incorrectas de S3 se sembraron en el laboratorio?

Un bucket público por su política y por su ACL, ese mismo bucket sin cifrado, sin política solo TLS y sin versionado, y la cuenta sin bloqueo de acceso público.

### ¿Qué problemas de red y de base de datos se sembraron?

Un grupo de seguridad con SSH y RDP abiertos a 0.0.0.0/0, el grupo por defecto con reglas, el cifrado por defecto de EBS apagado en las dos regiones y una base RDS sin cifrar, pública y sin copias automáticas.

### ¿Qué servicios de registro y monitoreo faltaban al principio?

No había CloudTrail, GuardDuty, AWS Config, Security Hub ni plan de AWS Backup, y una clave KMS no tenía rotación.

### ¿Para quién es este caso de evidencias SOC 2 en AWS?

Para firmas CPA pequeñas y consultoras vCISO que preparan a un cliente para una auditoría SOC 2 y necesitan el trabajo práctico en AWS hecho con su propia marca.

### ¿Qué es un vCISO?

Un CISO virtual o fraccional: un responsable de seguridad externo que trabaja a tiempo parcial para varias empresas y a menudo las guía en marcos como SOC 2.

### ¿Qué significa preparación para SOC 2 (readiness)?

Es el trabajo antes de la auditoría: encontrar brechas, corregirlas y reunir evidencias para que el auditor pueda probar los controles. No es la auditoría en sí.

### ¿Puedo filtrar las evidencias de muestra por criterio SOC 2 en la página?

Sí. El explorador filtra por Trust Services Criterion y cambia entre antes y después del endurecimiento, con los mismos archivos que se pueden descargar.

### ¿Qué archivos de muestra puedo descargar del caso?

El informe de después con marca, el informe de antes, el CSV para subir a Vanta o Drata, el CSV de revisión trimestral de accesos, el manifiesto SHA-256, la plantilla del rol de solo lectura y cinco plantillas de políticas.

### ¿Qué diferencia hay entre SOC 2 Tipo 1 y Tipo 2?

Un informe Tipo 1 evalúa si los controles están bien diseñados en un momento dado; un Tipo 2 además prueba si funcionaron de forma efectiva durante un periodo.

### ¿Por qué las evidencias SOC 2 deben recolectarse varias veces en el tiempo?

Cuando el auditor prueba controles durante un periodo, las evidencias fechadas de varios momentos muestran que el control siguió funcionando, no solo que se arregló una vez antes de la auditoría.

### ¿Por qué importa el MFA del usuario root de AWS para SOC 2?

El root tiene control total de la cuenta, así que una contraseña robada sin MFA es un compromiso total. La buena práctica es root con MFA de hardware, sin claves de acceso y sin uso diario.

### ¿Por qué rotar las claves de acceso de AWS en 90 días o menos?

Una clave de larga vida que se filtra le sirve al atacante hasta que cambia. El recolector marca las claves activas de más de 90 días, y los roles temporales con OIDC evitan las claves largas.

### ¿Por qué es un problema una política IAM que permite todo sobre todo?

Da poder de administrador total a quien la tenga y rompe el mínimo privilegio. El recolector marca bajo CC6.3 cualquier política propia adjunta que conceda todas las acciones sobre todos los recursos.

### ¿Qué es el bloqueo de acceso público de S3 a nivel de cuenta?

Un ajuste que anula las políticas y ACL de bucket que harían públicos los datos, en todos los buckets de la cuenta. Es uno de los 25 controles.

### ¿Por qué los buckets de S3 deben rechazar peticiones sin TLS?

Para que los datos nunca viajen sin cifrar. Una política de bucket que niega las peticiones sin transporte seguro lo impone a cualquier cliente.

### ¿Qué hace la validación de archivos de registro de CloudTrail?

Crea archivos de resumen firmados para poder demostrar después si los registros de CloudTrail se modificaron o borraron tras entregarse.

### ¿Por qué revisar GuardDuty en cada región, incluso las que no se usan?

Un atacante con credenciales robadas puede crear recursos en regiones que usted nunca usa. El recolector revisa GuardDuty, Config, Security Hub y el cifrado de EBS por región.

### ¿El caso usa datos de AWS de algún cliente real?

No. Todo sale del laboratorio ficticio Agenda Ceiba en una cuenta falsa; ninguna cifra viene de una cuenta real de AWS.

### ¿Quién construyó el caso del recolector de evidencias SOC 2?

Jeremy López, de Jeiperd Solutions, con base en República Dominicana (UTC-4). Es trabajo de preparación: no emite informes SOC 2.

### ¿El recolector de evidencias SOC 2 es de código abierto?

Sí, el repositorio es público en GitHub con licencia MIT.

### ¿Cómo se probó la propia página del caso?

Pasan 13 de 13 pruebas automáticas y la página tuvo 0 violaciones de accesibilidad con axe en inglés y español, en modo claro y oscuro.

### ¿El endurecimiento destruyó algún recurso en el laboratorio?

No. La corrida de OpenTofu importó 2 recursos, añadió 40, cambió 2 y no destruyó ninguno, y un test exige ese cero.

### ¿Por qué el primer plan intentó destruir una clave KMS importada?

Moto no devuelve el campo de uso de la clave, así que el plan veía una diferencia y quería reemplazarla. Ignorar cambios en esos campos lo resolvió, porque destruir una clave de datos sería catastrófico.

### ¿Pasar estos 25 controles de AWS significa que mi cliente pasará SOC 2?

No. Cubren parte de los controles técnicos de AWS; SOC 2 también mira políticas, personas, proveedores y procesos, y solo el auditor decide si los controles son suficientes.

### ¿El recolector funciona con Azure o Google Cloud?

No. El recolector, el módulo de endurecimiento y el rol de solo lectura están hechos solo para AWS.

### ¿Se ha corrido contra AWS Organizations con varias cuentas?

No. El laboratorio es una sola cuenta simulada, y los ajustes a nivel de organización están entre lo que la simulación no puede mostrar.
