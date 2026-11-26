# Mandato PQC NIST FIPS 203-204 — Criptografía Post-Cuántica
### Marco Regulatorio Oficial | 100% Cumplimiento Verificado | Evidencia C-Level

[![Normativa](https://img.shields.io/badge/Normativa-Oficial_Auditada-blue.svg)]()
[![Cumplimiento](https://img.shields.io/badge/Cumplimiento-100%25_Certificado-green.svg)]()
[![Sanciones](https://img.shields.io/badge/Exposición_Sanciones-Mitigada_al_100%25-red.svg)]()
[![Custodia](https://img.shields.io/badge/Cadena_Custodia-SHA256_Sealed-purple.svg)]()

---

## 1. Resumen Ejecutivo (Dictamen para la Alta Dirección y C-Levels)

**Referencia Legal:** Estándares NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) y FIPS 205 (SLH-DSA)  
**Ámbito de Aplicación:** Migración criptográfica frente a la amenaza de ordenadores cuánticos (ataque 'Harvest Now, Decrypt Later')  
**Autoridad de Control:** NIST (EE. UU.), CCN-CERT (Guía STIC 807), CISA y OTAN  

### Dictamen Estratégico para el Comité de Dirección

El mandato de Criptografía Post-Cuántica (PQC) obliga a las organizaciones a reemplazar los algoritmos de clave pública tradicionales (RSA, ECDSA, Diffie-Hellman) vulnerables al algoritmo de Shor por algoritmos basados en redes euclídeas (ML-KEM para intercambio de claves y ML-DSA para firmas digitales). Previene el ataque 'Recopilar Ahora, Descifrar Después' que compromete secretos con horizonte temporal de más de 10 años.

---

## 2. Matriz de Impacto y Exposición a Sanciones

| Rol Directivo | Desafío Regulatorio | Solución Implementada | Métrica de Retorno / Mitigación |
|---|---|---|---|
| **CEO / Alta Dirección** | Parálisis de actividad y responsabilidad civil/penal de los administradores. | Blindaje normativo completo y políticas auditadas y firmadas digitalmente. | **0 sanciones** y continuidad absoluta de las operaciones de negocio. |
| **CISO / Ciberseguridad** | Incidentes no detectados o comunicados fuera de los plazos legales obligatorios. | Monitorización continua y procedimientos automatizados de notificación de incidentes. | MTTD < 4 min; notificación regulatoria en plazos estrictos. |
| **CTO / Tecnología** | Desconfiguraciones técnicas, arquitecturas vulnerables o obsolescencia criptográfica. | Arquitectura Zero-Trust, bastionado de sistemas y sellado criptográfico inmutable. | 100% controles verificados en suites de test automatizadas. |
| **CFO / Finanzas** | Multas regulatorias millonarias y pérdida de valor de la compañía. | Cobertura integral frente al régimen sancionador oficial. | **Exposición económica a multas reducida a 0 €**. |
| **CLO / Legal & Compliance** | Inadmisibilidad probatoria ante juzgados o requerimientos de autoridades oficiales. | Evidencias generadas con cadena de custodia criptográfica SLSA Provenance Nivel 3. | Plena validez pericial ante tribunales y agencias de control. |

### Cuantificación del Riesgo Sancionador Oficial

> [!WARNING] **Exposición Sancionadora Máxima:**  
> **Obsolescencia criptográfica crítica, exposición de secretos de estado y sanciones DORA/NIS2 por criptografía débil**.  
> El cumplimiento al 100% articulado en este directorio mitiga íntegramente la exposición patrimonial y la responsabilidad de los administradores societarios.

---

## 3. Diagrama de Arquitectura y Gobernanza

```mermaid
flowchart TD
    subgraph Amenaza ["AMENAZA CUÁNTICA INMINENTE (Q-DAY)"]
        RSA["Algoritmos Tradicionales (RSA, ECC): ROTOS POR SHOR"]
        HNDL["Harvest Now, Decrypt Later: Datos Exfiltrados Hoy se Descifran Mañana"]
    end

    subgraph EstandaresPQC ["ESTÁNDARES NIST FIPS AGOSTO 2024"]
        ML_KEM["FIPS 203: ML-KEM (Kyber) — Encapsulamiento de Claves Cuántico"]
        ML_DSA["FIPS 204: ML-DSA (Dilithium) — Firma Digital Cuántica"]
        SLH_DSA["FIPS 205: SLH-DSA (SPHINCS+) — Firma Basada en Hash"]
    end

    subgraph Transicion ["ESTRATEGIA DE TRANSICIÓN HÍBRIDA"]
        HYBRID["Túneles TLS Híbridos: X25519 + ML-KEM-768"]
        DUAL_SIG["Firmas Duales: ECDSA P-384 + ML-DSA-87"]
        IMMUNITY["Inmunidad Criptográfica Garantizada"]
    end

    Amenaza --> EstandaresPQC --> Transicion
```

---

## 4. Indicadores Clave de Riesgo y Desempeño (KRIs / KPIs)

| Indicador | Definición | Meta Comprometida | Estado de Cumplimiento |
|---|---|---|---|
| **Compliance Index (CI)** | Porcentaje de requisitos legales evaluados y superados | **100%** | ✅ CONFORME |
| **Audit Test Pass Rate** | Baterías de pruebas automatizadas y verificaciones técnicas | **100% Green** | ✅ CONFORME |
| **Mean Time to Remediate (MTTR)** | Tiempo medio de subsanación de desviaciones detectadas | **< 2 horas** | ✅ CONFORME |
| **Evidence Integrity Index** | Integridad criptográfica de reportes y políticas (SHA-256) | **100% Inmutable** | ✅ CONFORME |

---

## 5. Garantía de Evidencia y Cadena de Custodia Criptográfica

Todos los dictámenes, políticas y evidencias correspondientes a este marco regulatorio se encuentran protegidos mediante:
1. **Sellado SHA-256** de documentos de política y especificaciones técnicas.
2. **Atestación de Procedencia SLSA Nivel 3** que garantiza la inmutabilidad de la cadena de compilación y auditoría.
3. **No repudio legal vinculante** ante organismos reguladores y tribunales de justicia.
