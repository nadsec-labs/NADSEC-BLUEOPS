# XRed / Synaptics sur disque externe

**Analyse statique · Windows PE32 · Delphi**

Deux groupes d’horodatages concentrent 1 351 puis 314 exécutables identifiés comme infectés, soit **1 665 sur 1 977 (84,2 %)**. Le relevé initial signale aussi deux copies autonomes et trois classeurs suspects. Ces chiffres proviennent du relevé de l’analyse initiale. Le disque et les binaires ne sont pas distribués.

## Pourquoi examiner les ressources PE ?

L’apparence de pilote Synaptics explique peu la présence du même code dans autant de logiciels différents. La ressource `EXERESX` fournit un indice plus discriminant. Dans les trois cas testés selon le rapport, elle contenait un exécutable extractible. L’extraction seule ne garantit ni son intégrité ni son innocuité.

![Ressources RCDATA du corps XRed et des fichiers infectés](resources.png)

*Relevé annoté fourni avec l’analyse statique. Les tailles de KBHKS et XLSM sont en octets.*

## Échantillon

| Champ | Valeur |
|---|---|
| SHA256 | `dace069bb8db1c84c6daaacd967466d93834822303c8c2af4c8890452db2660c` |
| SHA1 | `96d8d2159db2e5e568aace011abb58a1660e6edc` |
| MD5 | `5ab1c9de42de59b29da7e1b29fb30183` |
| Imphash | `332f7ce65ead0adfb3d35147033aabe9` |
| Format | PE32 GUI, Delphi, non packé, 771 584 octets |
| Horodatage PE | `0x2A425E19` (1992), valeur factice typique de Delphi |
| Identité usurpée | « Synaptics Pointing Device Driver » 1.0.0.4 |
| Version interne | 106 |


## Chronologie du 25 mai 2026

| Heure du relevé | EXE concernés |
|---|---:|
| 20 h 03 à 20 h 06 | 1 351 |
| 22 h 41 à 22 h 43 | 314 |

Le lendemain, trois fichiers portant le préfixe `._cache_` sont compatibles avec une extraction locale. Les horodatages seuls ne permettent pas d’identifier la machine source ou de confirmer l’exécution des programmes.

## Du désassemblage aux pistes de détection

| Indice statique | Interprétation et vérification défensive |
|---|---|
| `EXEVSNX`, `EXERESX` et préfixe `._cache_` | Le code distingue les versions et conserve le programme hôte. Rechercher la création d’un exécutable temporaire à côté du fichier suspect et vérifier la filiation des processus. |
| `Synaptics.exe` et clé Run | Persistance possible sous une identité de pilote. Vérifier la signature, le chemin et la date de création de la valeur. |
| Gestionnaire d’ajout de lecteur | Propagation possible sur support amovible. La configuration analysée indique que la création d’autorun est désactivée par défaut. |
| Modèle XLSM et `~$cache1` | Examiner ensemble les classeurs, les fichiers cachés voisins et les changements de stratégie de sécurité Office. Un classeur signalé correspondait au modèle vierge. |
| `KBHks.dll` et hooks clavier | Capacité de collecte de frappes. Rechercher le chargement de la DLL et le corréler au processus parent. |
| `GetCMDAccess`, `GetScreenImage` et configuration SMTP | Capacités de commande distante, capture et envoi potentiel. Aucun transfert confirmé dans cette étude. |

Les exécutables 64 bits examinés étaient signalés comme sains. La contrainte de chargement depuis un processus 32 bits reste une hypothèse. Ce constat ne permet pas de déclarer les autres fichiers sûrs.

## Détection et limites

- [Indicateurs sélectionnés](iocs.csv) avec niveaux de confiance du relevé initial. Les domaines sont neutralisés. Les comptes, liens de téléchargement et secrets sont exclus.
- [YARA](xred_synaptics.yar) pour PE et DLL. Le rapport initial mentionne quatre PE et une DLL détectés, sans correspondance sur 298 autres fichiers. La version publique retire une alternative de détection sensible et peut manquer certaines variantes. Elle reste à tester. Les classeurs sont hors périmètre.
- [Suricata](xred_synaptics.rules) pour DNS et HTTP. Règles expérimentales non testées sur moteur. Un User-Agent seul est peu spécifique.

Ces fichiers sont propres à cette étude et restent séparés du catalogue principal.

## Réponse à incident

Isoler le support et les postes suspects, préserver les traces et vérifier les autres lecteurs exposés. Privilégier des copies logicielles de confiance. Contrôler les politiques Office et renouveler depuis un poste sain les accès potentiellement exposés.

## Sources et portée

L’étude repose sur le rapport initial et ses annotations de désassemblage Capstone. Aucune exécution en sandbox n’est attestée pour ce SHA-256. La disponibilité des infrastructures reste inconnue.

- [ANY.RUN — fiche de la famille XRed](https://any.run/malware-trends/xred/)
- [eSentire — XRed Backdoor](https://www.esentire.com/blog/xred-backdoor-the-hidden-threat-in-trojanized-programs)
