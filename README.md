# FlowTwins

Conjunto de pares de flujos de información insertados en aplicaciones Android reales de F-Droid. En cada par, las dos variantes comparten el origen y el destino del dato y difieren solo en una condición: la variante `pos` tiene `vuln = 1` y la variante `neg` tiene `vuln = 0`. En las familias de exposición e inyección, esa condición decide si el flujo incumple la política de seguridad; en las de validez (`V_*`), decide si el flujo que reporta FlowDroid ocurre realmente.

FlowTwins se construyó para entrenar y evaluar clasificadores de alertas de análisis estático que deben distinguir flujos con el mismo origen y destino. Es una de las contribuciones de la tesis *Detección de Vulnerabilidades en Aplicaciones Android mediante Análisis Estático de Flujos de Información y Modelos Transformer* (Universidad Nacional de San Agustín de Arequipa, 2026).

Código que genera el conjunto y entrena los modelos: https://github.com/PrincceMH/vulnerability-detection

## Contenido

| Archivo | Contenido |
|---|---|
| `muestras.jsonl` | Un flujo por línea, con sus representaciones R1, R2 y R3 y sus etiquetas. |
| `variantes.jsonl` | Una variante insertada por línea: familia, estilo, fuente, CWE y app anfitriona. |
| `anfitrionas.jsonl` | Las apps de F-Droid usadas como anfitrionas, con su versión. |

El conjunto no incluye archivos APK. Las apps anfitrionas se distribuyen en F-Droid con sus propias licencias, y las variantes se regeneran con el código del repositorio anterior (`python -m vulnflow dataset build`).

## Cifras

- Pares completos (variante `pos` y `neg`): 1029
- Flujos en esos pares: 2058
- Apps anfitrionas: 115
- Familias: 12
- Tipos de debilidad (CWE) cubiertos: 7
- Muestras en total, incluidas las rutas secundarias: 4294

| Familia | Pares | Diferencia entre las variantes |
|---|---:|---|
| E_BROADCAST | 108 | Mismo sendBroadcast(): Intent implícito frente a Intent restringido al propio paquete. |
| E_LOG_GUARD | 105 | Log.d incondicional frente a Log.d protegido por Log.isLoggable(DEBUG), desactivado por defecto. |
| V_INFEASIBLE | 105 | Análisis insensible a caminos: reporta un sumidero protegido por una condición imposible. |
| V_ARRAY | 103 | FlowDroid no distingue posiciones de un arreglo: reporta el flujo aunque se registre otra celda. |
| E_NETWORK | 102 | Misma conexión: URL http:// (texto claro) frente a https://. |
| V_LIST | 102 | Las colecciones se contaminan completas: se reporta el flujo aunque se lea otro elemento. |
| E_LOG_REDACT | 101 | Se registra el valor completo frente al valor enmascarado (solo los 4 últimos caracteres). |
| E_STORAGE | 98 | Mismo write(): archivo en almacenamiento externo compartido frente a archivo privado (MODE_PRIVATE). |
| I_PATH | 54 | Ruta construida con el valor recibido frente a la misma ruta normalizada con getName(). |
| I_SQL_PARAM | 54 | Consulta concatenada frente a consulta parametrizada con '?'. |
| I_SQL_EXPORT | 51 | Código idéntico; solo cambia el manifiesto: componente exportado frente a no exportado. |
| I_WEBVIEW | 46 | WebView con JavaScript carga la URL recibida frente a la misma carga con lista blanca de host. |

| CWE | Pares |
|---|---:|
| CWE-532 | 516 |
| CWE-927 | 108 |
| CWE-89 | 105 |
| CWE-319 | 102 |
| CWE-922 | 98 |
| CWE-22 | 54 |
| CWE-20 | 46 |

| Estilo de inserción | Pares |
|---|---:|
| helper | 345 |
| inline | 345 |
| field | 339 |

## Campos de las muestras

| Campo | Descripción |
|---|---|
| `sample_id` | Identificador del flujo. |
| `app_id`, `group` | APK que contiene el flujo y app anfitriona; las particiones se hacen por `group`. |
| `pair_id`, `case_id` | Par al que pertenece el flujo y caso que agrupa los estilos de un mismo par. |
| `variant` | `pos` (`vuln = 1`) o `neg` (`vuln = 0`). |
| `primary` | `true` si es la ruta principal del flujo insertado. |
| `family`, `family_group` | Familia del par y su grupo. |
| `style` | Forma de la inserción: `inline`, `helper` o `field`. |
| `source_key`, `source_category`, `sink_category` | Fuente del dato y categorías de origen y destino. |
| `cwe` | Debilidad asociada a la regla de la política. |
| `labels` | `v` (el flujo es válido), `s` (incumple la política) y `vuln` (ambas cosas a la vez). |
| `reps` | Representaciones: `R1` (origen y destino), `R2` (R1 y la ruta) y `R3` (R2 y el contexto del destino). |
| `rep_meta` | Datos de la construcción de las representaciones (longitud, recortes). |
| `measured_level` | Primera representación en la que difieren las dos variantes del par. |
| `expected_level`, `evidence` | Nivel en el que se espera la diferencia y dónde está la evidencia. |

## Uso

```python
import json

with open("muestras.jsonl", encoding="utf-8") as fh:
    muestras = [json.loads(linea) for linea in fh]
pares = [m for m in muestras if m["primary"]]
```

En la tesis, las particiones se hicieron por app anfitriona (`group`) y por familia, con las semillas 13 y 29. El código del repositorio anterior las reproduce.

## Licencia

Los datos se distribuyen bajo Creative Commons Atribución 4.0 Internacional (CC BY 4.0). Las representaciones contienen fragmentos de código de las apps anfitrionas, que conservan la licencia de cada app en F-Droid.

## Cita

Mariños Hilario, P. Y. (2026). *Detección de Vulnerabilidades en Aplicaciones Android mediante Análisis Estático de Flujos de Información y Modelos Transformer* [Tesis de pregrado]. Universidad Nacional de San Agustín de Arequipa.

Conjunto exportado el 14/12/2026.
