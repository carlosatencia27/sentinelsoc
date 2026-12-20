# Política de seguridad

## Uso permitido

SentinelSOC es un proyecto de portafolio. Se probó **solo** con logs sintéticos de un laboratorio propio (empresa ficticia
Acme Andina). Úsalo con logs de sistemas que te pertenezcan o que tengas permiso de monitorear.

## Reportar una vulnerabilidad

Abre un aviso privado en la pestaña **Security → Report a vulnerability** de este repositorio. No publiques el detalle en
un issue. Incluye pasos para reproducir y el impacto. Respondo en un máximo de 7 días.

## Prácticas del proyecto

- Ningún token ni contraseña vive en el repositorio. El compose genera tokens aleatorios en un volumen de Docker.
- Toda acción de alto impacto requiere aprobación humana con motivo; el asistente nunca ejecuta nada.
- Contenedores sin root; panel servido por nginx sin privilegios con CSP estricta.
- CI con pruebas, métricas de detección y escaneo de código, secretos y dependencias en cada cambio.
