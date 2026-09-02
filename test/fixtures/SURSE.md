# SURSE: de unde vin fixturile din acest director

Act de provenienta pentru poarta de secrete (`scripts/poarta-secrete.cjs`, clasa COD TERT).

| fisier | ce e | de unde vine |
|---|---|---|
| `sphincs-sha2-128s-acvp-tg31.json` | vectori de proba SLH-DSA-SHA2-128s (FIPS 205) | NIST ACVP-Server, `gen-val/json-files/SLH-DSA-sigVer-FIPS205` (github.com/usnistgov/ACVP-Server); cheile publice si semnaturile sunt ale vectorilor NIST, nu ale nimanui de la Aere Network |
| `mldsa44-acvp-tg8.json` | vectori de proba ML-DSA-44 (FIPS 204) | NIST ACVP-Server, `gen-val/json-files/ML-DSA-sigVer-FIPS204` |
| `kzg-point-evaluation-kat.json` | vectori KZG (EIP-4844 point evaluation) | vectorii de referinta ai precompilei 0x0a |
| `aere-genesis-header.json`, `aere-halo2-cubic-proof.json`, `da/` | antetul de geneza al lantului 2800 si o dovada Halo2 de proba | generate de noi din lantul public; nu contin chei |
