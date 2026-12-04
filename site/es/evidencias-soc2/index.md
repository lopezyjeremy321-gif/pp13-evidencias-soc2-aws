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

### ¿El recolector de evidencias SOC 2 hace cambios en la cuenta de AWS de mi cliente?

No, el recolector es de solo lectura: su sesión boto3 bloquea en el código cualquier llamada que no sea de lectura (solo Get/List/Describe). El cliente despliega un rol con las políticas SecurityAudit y ViewOnlyAccess de AWS, ExternalId y MFA obligatoria.

### ¿Qué controles de AWS revisa para los Trust Services Criteria de SOC 2?

25 controles mapeados a criterios como CC6.1, CC6.3, CC6.6, CC6.7, CC7.1, CC7.2 y A1.2, sobre IAM, S3, grupos de seguridad, EBS, RDS, KMS, CloudTrail, GuardDuty, AWS Config, Security Hub y AWS Backup.

### ¿Qué incluye la carpeta de evidencias para la auditoría?

Resultado por control, datos crudos de la API, un CSV de revisión trimestral de accesos para que el dueño lo firme, un CSV para subir como evidencia a Vanta o Drata, un informe con la marca de la firma y un manifiesto SHA-256.

### ¿Se integra de forma nativa con Vanta o Drata?

No. La exportación CSV es un archivo genérico para subir como evidencia, no una integración nativa con Vanta o Drata.

### ¿Usted emite el informe SOC 2 o le vende directamente a mis clientes?

No. Trabajo como subcontratista de firmas CPA y consultoras vCISO, con una tarifa acordada con la firma y con su marca. Solo la firma CPA emite el informe SOC 2, y no le vendo directamente a sus clientes.

### ¿Se ha probado en una cuenta real de AWS?

Todavía no: todo corrió contra moto, un AWS simulado, donde los controles que pasan subieron del 4 % al 96 %. Una cuenta real mostrará cosas que la simulación no puede, como costos, latencia y ajustes de la organización.

### ¿Cómo le da mi cliente acceso al recolector a su cuenta de AWS?

El cliente despliega una pila de CloudFormation con rol-auditor.yaml, indicando el ID de 12 dígitos de la cuenta del auditor, un ExternalId de al menos 16 caracteres acordado por escrito y la duración de la sesión.

### ¿Qué es un ExternalId y por qué lo exige el rol de solo lectura?

Es un valor secreto compartido que el rol comprueba al asumirse, y evita el problema del «confused deputy», en el que un tercero engaña a un contratista para usar su acceso sobre la cuenta equivocada.

### ¿Cuánto dura una sesión con el rol de auditor?

Entre 15 y 60 minutos; la plantilla usa por defecto el máximo de 3.600 segundos.

### ¿Qué pasa si el código del recolector intenta una llamada de escritura?

La llamada se bloquea en el código con un error antes de llegar a AWS: solo pasan operaciones de lectura como Get, List, Describe, Head, Lookup, Search y BatchGet, y un test lo comprueba.

### ¿Qué comando ejecuta el recolector contra una cuenta real?

python -m evidencias.recolector --perfil client-auditor --firma "Nombre de la firma" --salida out/ , con el perfil de AWS que asume el rol de solo lectura del cliente.

### ¿Cómo pongo el nombre de mi firma en el informe de evidencias?

Se pasa el nombre de la firma con la opción --firma; el informe HTML se genera con esa marca.

### ¿En qué idiomas se genera el informe de evidencias?

Inglés y español: cada corrida produce las dos versiones del informe.

### ¿Para qué sirve el manifiesto SHA-256 de la carpeta de evidencias?

Lista el hash SHA-256 de cada archivo de la carpeta, para que cualquiera pueda comprobar después que ninguna evidencia se modificó tras la recolección.

### ¿Qué contiene el CSV de revisión trimestral de accesos?

Una fila por usuario IAM con grupos, políticas directas, acceso a consola, MFA, estado y rotación de claves y último acceso, más columnas vacías de mantener o quitar, aprobado por y fecha para que firme el dueño.

### ¿Qué columnas tiene el CSV para subir a Vanta o Drata?

control_id, control, tsc, status, resource, detail, evidence_file y collected_at, una fila por control y recurso.

### ¿Qué datos crudos de AWS se guardan con las evidencias?

Las respuestas de la API que sostienen las revisiones, guardadas en JSON por servicio, por ejemplo rastros de CloudTrail, grupos de seguridad, usuarios y resumen de IAM, instancias RDS y buckets S3.

### ¿Se pueden recolectar las evidencias automáticamente cada semana?

Sí, hay un flujo de GitHub Actions listo para correr cada lunes a las 07:00 hora de República Dominicana y a demanda. Aún no está activo; hay que copiarlo al repositorio del cliente.

### ¿Dónde debe estar el flujo semanal de evidencias?

En el repositorio privado del cliente. Las evidencias nunca se publican en un repositorio público.

### ¿Por qué usar OIDC en vez de claves de acceso para la corrida semanal?

OIDC da a GitHub Actions credenciales temporales, así que no se guarda ninguna clave de larga vida. El rol del cliente solo confía en ese repositorio y en la rama main.

### ¿Cuánto tiempo se guardan los archivos de evidencias semanales?

El flujo sube la carpeta de cada corrida como artefacto con retención de 400 días.

### ¿Qué cambia en la cuenta el módulo de endurecimiento con OpenTofu?

Política de contraseñas, MFA por grupo, rol OIDC para CI, bloqueo de acceso público de S3, KMS con rotación, CloudTrail multirregión, GuardDuty, Config, Security Hub, cifrado de EBS, grupo por defecto cerrado, SSH solo desde VPN, RDS cifrado y AWS Backup.

### ¿Cómo se revisan los cambios de endurecimiento antes de llegar a la cuenta?

Se aplican como código mediante un pull request, así la firma y el cliente pueden leer el plan antes de que cambie nada.

### ¿El endurecimiento vuelve a crear recursos que el cliente ya tiene?

No. Los recursos existentes se importan al código en lugar de recrearse; en el laboratorio se importaron 2.

### ¿Cómo se corrige una base RDS sin cifrar sin perder datos?

Se copia una instantánea con cifrado y se restaura una instancia nueva cifrada desde ella. La base vieja se retira solo después del cambio, con aprobación por escrito.

### ¿Qué operaciones necesitan la aprobación por escrito del cliente?

Borrar la clave de acceso vieja, retirar el usuario con privilegios excesivos, el registro del MFA del usuario y retirar la base sin cifrar después del cambio.

### ¿Quién activa el MFA del usuario root de AWS?

El dueño de la cuenta, en la consola de AWS. No se puede hacer por API, así que queda en sus manos y el control falla hasta que lo haga.

### ¿Cómo maneja el endurecimiento el acceso SSH a los servidores?

Reemplaza SSH y RDP abiertos a Internet por un grupo de seguridad de administración que solo permite SSH desde el rango de direcciones de la VPN.

### ¿Qué configuración de copias añade el módulo de endurecimiento?

Una bóveda de AWS Backup y un plan diario que selecciona recursos por etiqueta, además de las copias automáticas de RDS de 7 días o más.

### ¿Qué plantillas de políticas SOC 2 se incluyen?

Cinco, en inglés y español: control de acceso, registro y monitoreo, gestión de cambios, copias y recuperación, y cifrado y red.

### ¿Se pueden entregar las plantillas de políticas a un cliente tal cual?

No. Son un punto de partida que la dirección del cliente adapta y aprueba, la firma auditora decide si bastan y conviene que un abogado las revise antes. Esto no es asesoría legal.

### ¿Cómo se vinculan las plantillas de políticas con los controles técnicos?

Cada plantilla nombra sus Trust Services Criteria y los controles del recolector que la evidencian; por ejemplo, control de acceso cubre CC6.1 a CC6.3 con siete revisiones de IAM.

### ¿El equipo de mi cliente puede usar Terraform en vez de OpenTofu?

Sí. Se eligió OpenTofu por su licencia abierta MPL-2.0, pero el mismo HCL funciona con Terraform y el proveedor hashicorp/aws.

### ¿Cómo empieza una firma CPA a trabajar con usted en el AWS de un cliente?

Reserve una llamada de 15 minutos desde la página o escriba por correo; la página enlazada «Cómo funciona la subcontratación» explica el acuerdo.

### ¿Mi cliente tiene que darle acceso de administrador a su cuenta de AWS?

No. Las evidencias se recolectan con el rol de solo lectura, los cambios van como código revisable en un pull request y las operaciones delicadas necesitan aprobación por escrito.

### ¿Qué necesito instalado para ejecutar el recolector yo mismo?

Python 3.12 y los paquetes de requirements.txt, más un perfil de AWS que pueda asumir el rol de solo lectura del cliente.

### ¿Mi firma puede ejecutar el recolector por su cuenta sin contratarlo?

Sí, el código tiene licencia MIT y el README trae los comandos. La contratación cubre el trabajo práctico en AWS: endurecimiento, operaciones aprobadas y entrega de evidencias.

### ¿Cómo se organizan las carpetas de evidencias entre corridas?

Cada corrida escribe una carpeta con fecha y una etiqueta de fase, como antes, después o semanal, para que las recolecciones no se pisen.

### ¿Qué registra el archivo controles.json de cada control?

El ID y el nombre del control, sus Trust Services Criteria, PASS o FAIL, el recurso revisado y un detalle breve de lo encontrado.

### ¿Qué muestra de un vistazo el resumen de cada corrida?

La cuenta y las regiones, cuántos controles pasaron, el número de recursos públicos no intencionados, las llamadas de lectura a la API y el estado de cada control.

### ¿El recolector asocia los hallazgos a ISO 27001 u otros marcos?

No. Los 25 controles están asociados solo a los Trust Services Criteria de SOC 2.

### ¿Cómo retira mi cliente el acceso del recolector cuando termina el trabajo?

Borrando la pila de CloudFormation, lo que elimina el rol de solo lectura; sin él, el recolector ya no puede entrar.

### ¿Qué permiten las políticas SecurityAudit y ViewOnlyAccess?

Ambas son políticas de solo lectura administradas por AWS: SecurityAudit lee la configuración de seguridad y ViewOnlyAccess lista y describe recursos. Ninguna permite crear, cambiar ni borrar nada.

### ¿El recolector lee los archivos de S3 o los registros de las bases de datos?

No. Los 25 controles miran configuración como políticas, cifrado, acceso público y registros, no el contenido guardado en los buckets o bases de datos.

### ¿Cómo exige el endurecimiento el MFA a los desarrolladores?

Los desarrolladores van en un grupo IAM con una política que exige MFA, y cada usuario registra su dispositivo como operación aprobada.

### ¿Qué claves KMS crea el endurecimiento?

Claves KMS administradas por el cliente para los datos y para la aplicación, con rotación anual activada.

### ¿A dónde van los registros de CloudTrail tras el endurecimiento?

A un bucket de registros dedicado, privado, cifrado, versionado y solo TLS, alimentado por un rastro multirregión con validación de archivos.

### ¿El endurecimiento podría romper la producción de mi cliente sin aviso?

El plan se revisa en un pull request antes de aplicarse, las operaciones destructivas piden aprobación por escrito y en el laboratorio un test exigió cero recursos destruidos. Una cuenta real igual necesita su propia revisión.

### ¿Revisa todas las regiones de AWS que tenga el cliente?

Los ajustes por región como GuardDuty, AWS Config, Security Hub y el cifrado por defecto de EBS se revisan región por región; el laboratorio cubrió dos regiones.

### ¿Cuánto tiempo guarda el plan diario de AWS Backup los puntos de recuperación?

El plan corre cada día a las 07:00 UTC y borra cada punto de recuperación a los 35 días, cifrado con la clave KMS de datos.
