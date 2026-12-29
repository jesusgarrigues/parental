# Registro de incidencias

Historial de los fallos encontrados en Parental, su causa y cómo se resolvieron. Sirve para revisar decisiones pasadas, detectar problemas que se repiten y ver cómo ha ido creciendo la aplicación. Cada incidencia tiene además su issue en GitHub con el detalle completo.

Las entradas más recientes van primero. No se incluyen IPs, usuarios ni credenciales.

## Cómo añadir una incidencia

1. Abre el issue con título `[Error] …` y etiqueta `bug`: problema, causa, solución y propuesta.
2. Añade una ficha en «Fichas detalladas» con esta plantilla y una fila en el «Índice».

```markdown
### AAAA-MM-DD · Título breve (#issue)

- **Síntoma:** qué se veía y dónde.
- **Causa:** por qué ocurría, con la comprobación que lo confirma.
- **Solución:** qué se cambió (archivos, versiones) y cómo se verificó.
- **Despliegue:** qué hay que hacer en la instalación (imagen, reconexión, nada).
- **Lecciones / pendiente:** qué evitaría que se repita.
```

## Fichas detalladas

### 2026-12-29 · El aviso no llegaba al niño en cada intento (#138)

- **Síntoma:** un niño abre YouTube en su iPad y no le sale «Estás intentando usar YouTube», aunque el aviso de prueba funciona y los adultos sí lo reciben.
- **Causa:** había 15 minutos de espera por dispositivo y servicio, contados desde el intento anterior aunque ese aviso no se hubiera enviado a nadie. Además, las consultas repetidas se unen en un mismo evento durante unos minutos y un evento ya visto no volvía a avisar.
- **Solución:** el dispositivo bloqueado recibe el aviso en cada intento (`prompt_again` en `notification_center.py`); solo se unen las consultas de un mismo minuto (`PROMPT_GAP`). El intervalo queda para los adultos, que no reciben más avisos que antes. `sw.js` usa `renotify` para que un segundo aviso no sustituya al anterior en silencio. Cinco pruebas nuevas en `test_notification_center.py`.
- **Despliegue:** actualizar la imagen y volver a abrir Parental en cada iPad para que cargue el nuevo `sw.js`.
- **Lecciones / pendiente:** si una app insiste en segundo plano, el aviso puede repetirse cada minuto; valorar entonces un límite. Los falsos avisos de «Amazon» se resuelven en AdGuard permitiendo los servidores de AWS y CloudFront a esos clientes.

### 2026-12-19 · Detección automática del dispositivo con un nombre DNS único (#134)

- **Síntoma:** había que marcar a mano «Es este dispositivo» en cada aparato (#132).
- **Causa:** la web no puede leer la IP local del móvil y el servidor solo ve la IP pública de casa por el proxy.
- **Solución:** nombre aleatorio de un solo uso (`<hex>.id.<dominio>`); el navegador lo resuelve por DNS y el servidor busca en el registro de consultas de AdGuard qué cliente lo pidió (`device_probe` / `device_resolve` en `app.py`). Solo se acepta con un único cliente visible para el usuario. La CSP permite `connect-src https://*.id.<dominio>` únicamente cuando hay dominio. `test_device.py` cubre acierto, ausencia, ambigüedad, nombres parecidos, ámbito del usuario y caducidad.
- **Despliegue:** reconstruir la imagen. No hace falta crear registros DNS: AdGuard registra la consulta aunque el nombre no exista.
- **Lecciones / pendiente:** no funciona con datos móviles, DNS cifrado ni Private Relay (se quitó el botón manual a petición de Jesús, 19/12: solo queda la marca «📍 Este dispositivo» y la primera posición, sin botones). Se reintenta cada 6 horas mientras no haya dispositivo marcado.

### 2026-12-19 · El cliente del dispositivo actual sale el primero (#132)

- **Síntoma:** al abrir Parental desde un móvil o tablet de la familia había que buscar su cliente entre todos.
- **Causa:** la lista de clientes tiene un orden fijo y la app no sabe desde qué dispositivo se abre: la petición llega por el proxy y no se ve la IP local.
- **Solución:** botón «Es este dispositivo» en cada tarjeta; se guarda en `localStorage` del navegador (`parental-this-device:v1`) y ese cliente se ordena el primero, con borde naranja y opción de quitarlo.
- **Despliegue:** reconstruir la imagen. Cada persona marca su dispositivo una vez en cada navegador.
- **Lecciones / pendiente:** la detección automática no es fiable detrás del proxy. Si borra los datos del navegador, hay que volver a marcarlo.

### 2026-12-19 · Face ID / huella para abrir Parental en dispositivos vinculados (#127)

- **Síntoma:** con la sesión larga (#125), quien coja un móvil desbloqueado entra en Parental sin ninguna barrera.
- **Causa:** la identidad del dispositivo era solo una cookie de sesión; nada verificaba a la persona.
- **Solución:** passkeys WebAuthn con verificación de usuario obligatoria (`passkeys.py`, `assets/passkeys.js`, tabla `passkeys`, `webauthn==3.1.0`). Con una passkey registrada la sesión se bloquea a los 5 minutos sin uso y al reabrir la app. El candado lo impone el servidor (HTTP 423 salvo desbloquear o cerrar sesión). Quitar una passkey exige la contraseña; registrar una solo exige la verificación biométrica del dispositivo (se quitó la contraseña a petición de Jesús, 19/12). `test_passkeys.py` usa un autenticador simulado: rechaza aserciones sin verificación de usuario, con otro origen o repetidas.
- **Despliegue:** reconstruir la imagen. Cada adulto activa Face ID en Mi perfil desde su móvil. Si el proxy no reenvía el Host original, definir `PASSKEY_ORIGIN`.
- **Lecciones / pendiente:** al desplegar, `passkeys.js` devolvía 401 porque `app.py` sirve los ficheros de `assets/` desde una lista y faltaba añadirlo; corregido y cubierto en `test_passkeys.py`. La contraseña sigue abriendo siempre; si un niño la conociera, el candado no sirve. Falta probar en iPhone real con la PWA instalada.

### 2026-12-19 · Pynintendoparental 2.7.2 por el paso de Nintendo a la API v3 (#126)

- **Síntoma:** ninguno todavía; la versión 2.7.1 fallaría cuando Nintendo retire la API v2.
- **Causa:** Nintendo movió a `v3` la lista de consolas, la consola y los ajustes parentales, y esa versión ya no trae `parentalControlSettingState` ni `alarmSetting`.
- **Solución:** `requirements.txt` pasa a `pynintendoparental==2.7.2`. `nintendo.py` ya leía esos campos de forma tolerante. Pasan los tests.
- **Despliegue:** reconstruir la imagen; no hace falta reconectar la cuenta Nintendo.
- **Lecciones / pendiente:** vigilar las versiones del grupo `nintendo` y comprobar tras desplegar que se leen las consolas.

### 2026-12-19 · El acceso caducaba a las 12 horas (#125)

- **Síntoma:** había que volver a entrar casi cada día, con contraseña o Authentik, que es lento.
- **Causa:** sesión y cookie de 43200 s fijos, sin renovación.
- **Solución:** 90 días con renovación al usar la app (`auth.SESSION_TTL`).
- **Despliegue:** reconstruir la imagen. Las sesiones abiertas se cierran una vez al reiniciar el contenedor.
- **Lecciones / pendiente:** una sesión larga exige un segundo factor local (#127).

### 2026-11-28 · Nintendo rechaza las consultas con «update_required» (#123)

- **Síntoma:** la integración con Nintendo deja de leer las consolas y de conceder tiempo. En el registro solo aparece `Error interno de sincronización … GroupError en app.py:558 reconcile`, sin mencionar a Nintendo.
- **Causa:** `pynintendoparental==2.6.3` se identifica ante la API como la app móvil Nintendo Switch Parental Controls **2.6.0 (build 700)**. Nintendo dejó de aceptar esa versión y responde `HTTP 400 (update_required)`. Comprobado desde el contenedor en producción, solo con lecturas y la sesión guardada: con 2.6.0/700 falla y con 2.7.0/740 responde bien.
- **Solución:** `requirements.txt` pasa a `pynintendoparental==2.7.1` (26/11/2026), que envía la versión 2.7.0/740. Esta versión de la biblioteca solo añade cambios compatibles: `discover_devices()`, el parámetro opcional `monthly_summary` en `update()` y la creación de jugadores a partir del resumen diario. Los métodos que usa `nintendo.py` no cambian. Además, `_safe_error` en `nintendo.py` traducía cualquier HTTP 400 como «Nintendo ha rechazado la sesión. Vuelve a conectar la cuenta», que no lo arregla. Ahora el código `update_required` muestra «Nintendo exige una versión más reciente de la integración. Actualiza la imagen Docker de Parental». Hay pruebas nuevas en `SafeErrorTests`. Pasan los 260 tests de la CI y `test_http.py`.
- **Despliegue:** reconstruir la imagen y volver a crear el contenedor. No hace falta volver a conectar la cuenta Nintendo.
- **Lecciones / pendiente:** Nintendo exige cada cierto tiempo una versión nueva de la app, y eso rompe la integración sin aviso. Hay que fusionar pronto los PR de Dependabot del grupo `nintendo`. Si vuelve a aparecer el aviso «Nintendo exige una versión más reciente», hay que buscar una versión nueva de `pynintendoparental`.

## Índice

| Fecha | Issue | Área | Incidencia |
|---|---|---|---|
| 2026-12-29 | [#138](https://github.com/jesusgarrigues/parental/issues/138) | Avisos | El aviso no llegaba al niño en cada intento |
| 2026-12-19 | [#134](https://github.com/jesusgarrigues/parental/issues/134) | Interfaz | Detección automática del dispositivo con un nombre DNS único |
| 2026-12-19 | [#132](https://github.com/jesusgarrigues/parental/issues/132) | Interfaz | El cliente del dispositivo actual sale el primero |
| 2026-12-19 | [#127](https://github.com/jesusgarrigues/parental/issues/127) | Acceso | Face ID / huella para abrir Parental en dispositivos vinculados |
| 2026-12-19 | [#126](https://github.com/jesusgarrigues/parental/issues/126) | Nintendo | pynintendoparental 2.7.2 por el paso de Nintendo a la API v3 |
| 2026-12-19 | [#125](https://github.com/jesusgarrigues/parental/issues/125) | Acceso | El acceso caducaba a las 12 horas |
| 2026-11-28 | [#123](https://github.com/jesusgarrigues/parental/issues/123) | Nintendo | Nintendo rechaza las consultas con «update_required» por la versión de app de pynintendoparental 2.6.3 |
| 2026-11-03 | [#119](https://github.com/jesusgarrigues/parental/issues/119) | AdGuard | Un cliente creado en AdGuard que aún no está en la réplica impide guardar o conceder tiempo |
| 2026-11-03 | [#118](https://github.com/jesusgarrigues/parental/issues/118) | AdGuard | Los fallos de AdGuard llegan como «respuesta JSON no válida (HTTP 502)» detrás de Cloudflare |
| 2026-11-03 | [#116](https://github.com/jesusgarrigues/parental/issues/116) | Interfaz | Los desplegables se cierran solos al refrescar |
| 2026-11-03 | [#115](https://github.com/jesusgarrigues/parental/issues/115) | CI | La prueba de navegador falla por avisos de CSP con el SVG hostil del sanitizador |
| 2026-11-03 | [#113](https://github.com/jesusgarrigues/parental/issues/113) | Interfaz | El desplegable «Dispositivos detectados automáticamente» se cierra solo al refrescar |
| 2026-11-03 | [#112](https://github.com/jesusgarrigues/parental/issues/112) | AdGuard | La zona horaria del horario de servicios se trata como configuración distinta entre servidores |
| 2026-11-03 | [#111](https://github.com/jesusgarrigues/parental/issues/111) | AdGuard | Un alta pendiente en la réplica bloquea todos los permisos y guardados |
| 2026-10-06 | [#83](https://github.com/jesusgarrigues/parental/issues/83) | Avisos | Avisos de bloqueos en la bandeja sin notificación del sistema en el móvil |
| 2026-10-05 | [#74](https://github.com/jesusgarrigues/parental/issues/74) | AdGuard | Detectar bloqueos de servicios con los motivos reales del registro |
| 2026-10-05 | [#73](https://github.com/jesusgarrigues/parental/issues/73) | Authentik | «Flow does not apply to current user» al volver de Google a Authentik |
| 2026-10-05 | [#58](https://github.com/jesusgarrigues/parental/issues/58) | Avisos | Activar avisos con estado visible, errores y compatibilidad con iPhone |
| 2026-10-05 | [#57](https://github.com/jesusgarrigues/parental/issues/57) | Interfaz | Elegir y guardar las caras o avatares de los usuarios |
| 2026-10-04 | [#55](https://github.com/jesusgarrigues/parental/issues/55) | PWA | Instalación como PWA en iPhone y Android |
| 2026-10-04 | [#45](https://github.com/jesusgarrigues/parental/issues/45) | Interfaz | Guardar ajustes del cliente no da resultado visible ni muestra errores |
| 2026-10-04 | [#44](https://github.com/jesusgarrigues/parental/issues/44) | Interfaz | Ocultar la edición de servicios mientras el cliente hereda los globales |
| 2026-10-04 | [#43](https://github.com/jesusgarrigues/parental/issues/43) | Interfaz | Ajustar el modal de configuración de clientes al ancho del móvil |
| 2026-10-04 | [#34](https://github.com/jesusgarrigues/parental/issues/34) | Nintendo | *(abierta)* Una concesión aceptada no aplica los minutos en la consola real |
| 2026-10-04 | [#32](https://github.com/jesusgarrigues/parental/issues/32) | Nintendo | Cerrar el seguimiento cuando Nintendo cambia desde otra app |
| 2026-10-04 | [#31](https://github.com/jesusgarrigues/parental/issues/31) | Nintendo | No dejar pendiente un segundo paso por una propuesta de horario incompleta |
| 2026-10-04 | [#30](https://github.com/jesusgarrigues/parental/issues/30) | Nintendo | No exigir cambio de hora para confirmar solo minutos extra |
| 2026-10-04 | [#28](https://github.com/jesusgarrigues/parental/issues/28) | Nintendo | Gestionar tiempo extra con límite diario de 0 y avisos ocultos |
| 2026-10-04 | [#13](https://github.com/jesusgarrigues/parental/issues/13) | Interfaz | La actualización borraba datos introducidos en formularios |
| 2026-10-04 | [#12](https://github.com/jesusgarrigues/parental/issues/12) | AdGuard | Diagnosticar fallos de conexión sin exponer credenciales |
| 2026-10-04 | [#11](https://github.com/jesusgarrigues/parental/issues/11) | Arranque | Fallo SQLite «unable to open database file» al arrancar |
