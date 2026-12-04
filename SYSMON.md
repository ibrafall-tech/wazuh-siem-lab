# Extension : Sysmon sur l'agent Windows

> Complément du [rapport principal](RAPPORT.md) : déploiement de **Sysmon** sur l'agent Windows `win-client`, intégration à Wazuh, puis un scénario d'accès aux identifiants (**MITRE T1003.001**, Mimikatz contre LSASS).

> ⚠️ Le poste Windows n'étant pas une VM jetable, le scénario a été exécuté depuis un **compte local temporaire** (`tpwazuh`), supprimé à la fin du TP : aucune donnée du compte principal n'apparaît dans les résultats.

---

## Résultat en bref

| Point testé | Résultat |
|---|---|
| Installation de Sysmon (config SwiftOnSecurity) | ✅ Service `Sysmon64` en *Running* |
| Lecture du canal Sysmon par l'agent | ✅ `Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'` |
| Remontée dans le dashboard | ✅ 77 événements Sysmon sur 24 h pour `win-client` |
| Extraction d'identifiants (Mimikatz) | ❌ Bloquée par Windows 11 : LSASS protégé |
| Trace de Mimikatz dans Wazuh | ❌ Perdue : agent déconnecté du serveur au moment du test |
| Détection imprévue | ✅ Alerte **92213**, niveau **15**, MITRE **T1105** : faux positif de l'installeur Edge |

Deux échecs, l'un côté système et l'autre côté réseau, et une vraie détection : un résultat moins lisse qu'une démonstration, mais plus proche d'un cas réel.

## 1. Installation de Sysmon

Configuration communautaire [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) :

```powershell
New-Item -ItemType Directory -Path C:\Sysmon -Force
Invoke-WebRequest -Uri https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile C:\Sysmon\sysmonconfig-export.xml
Invoke-WebRequest -Uri https://download.sysinternals.com/files/Sysmon.zip -OutFile C:\Sysmon\Sysmon.zip
Expand-Archive -Path C:\Sysmon\Sysmon.zip -DestinationPath C:\Sysmon -Force
C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig-export.xml
Get-Service Sysmon64
```

![Installation de Sysmon](captures/10-sysmon-installation.png)

*Difficulté :* une première erreur 404 venait d'une faute dans l'URL (`sysmonconfig` au lieu de `sysmon-config`, le nom exact du dépôt).

## 2. Intégration à l'agent Wazuh

Par défaut, l'agent Windows ne lit pas le canal Sysmon. Ajout dans `ossec.conf` ([config/ossec-agent-sysmon.xml](config/ossec-agent-sysmon.xml)) :

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Puis `Restart-Service WazuhSvc`. Contrôle local (`Get-WinEvent`) : événements *Process Create* (ID 1), *Network connection* (ID 3) et *Dns query* (ID 22). Le journal de l'agent confirme la lecture du canal :

![Événements Sysmon et ossec.log](captures/11-sysmon-evenements-ossec-log.png)

## 3. Scénario : Mimikatz contre LSASS (T1003.001)

Depuis une console administrateur du compte `tpwazuh` :

```
mimikatz # privilege::debug
Privilege '20' OK
mimikatz # sekurlsa::logonpasswords
ERROR kuhl_m_sekurlsa_acquireLSA ; Logon list
```

![Mimikatz : accès à LSASS refusé](captures/12-mimikatz-lsass-protege.png)

`SeDebugPrivilege` est obtenu, mais la lecture de la mémoire de `lsass.exe` échoue : sur Windows 11 (build 26200), LSASS est protégé (RunAsPPL / Credential Guard, actifs par défaut). Du point de vue défensif, c'est un bon résultat : la protection native a suffi, indépendamment du SIEM.

## 4. Pourquoi l'exécution n'apparaît pas dans Wazuh

Aucune trace de `mimikatz.exe` dans Discover (recherches sur `image`, `commandLine`, `targetFilename`, `full_log`). Le journal de l'agent donne la raison : au moment du test (09:05), l'agent n'arrivait pas à joindre `192.168.100.10:1514` ; il ne s'est reconnecté qu'à 09:15. L'événement, bien journalisé localement, n'a pas été conservé jusqu'à la reconnexion.

![Reconnexion de l'agent](captures/13-agent-reconnexion.png)

**Leçon :** la télémétrie Sysmon est fiable sur le poste, mais une coupure réseau peut faire perdre des événements côté SIEM si le tampon de l'agent est insuffisant.

## 5. Une détection imprévue : le faux positif Edge

Requête `agent.name:"win-client" and data.win.system.providerName:"Microsoft-Windows-Sysmon"` : 77 événements sur 24 h, dont une alerte de niveau 15 à 09:23.

![Événements Sysmon dans Discover](captures/14-discover-evenements-sysmon.png)

| Champ | Valeur |
|---|---|
| `rule.id` | 92213 |
| `rule.description` | Executable file dropped in folder commonly used by malware |
| `rule.level` | 15 |
| `rule.mitre` | T1105, Ingress Tool Transfer (Command and Control) |
| `data.win.eventdata.image` | `MicrosoftEdgeUpdate.exe` |
| `data.win.eventdata.targetFilename` | un installeur Edge déposé dans `AppData\Local\Temp` |

| L'événement Sysmon (ID 11, *File created*) | La règle déclenchée |
|---|---|
| ![Événement](captures/15-alerte-92213-evenement.png) | ![Règle 92213](captures/16-alerte-92213-regle.png) |

C'est un **faux positif** : la mise à jour légitime d'Edge dépose un exécutable dans un dossier temporaire, ce que la règle associe, à raison en général, à un téléchargement d'outil. Il prouve que la chaîne complète fonctionne (génération, transmission, décodage, alerte) et rappelle qu'une alerte critique se vérifie avant d'être traitée comme un incident.

## 6. Pour aller plus loin

- **Sysmon ID 10 (ProcessAccess)** : règle Wazuh alertant quand un processus hors liste blanche ouvre `lsass.exe`, même si l'accès échoue.
- **Sysmon ID 1 (ProcessCreate)** : détecter les arguments suspects (`sekurlsa`, `privilege::debug`) ou le hash du binaire.
- **Coupures réseau** : ajuster `<queue_size>` dans `ossec.conf` et alerter sur les agents déconnectés.
- **Délai de détection** : toujours raisonner en heure UTC pour mesurer le temps entre l'action et l'alerte.
- **Rejeu de traces** : affiner les règles avec des jeux publics (Mordor, EVTX-ATTACK-SAMPLES), sans dépendre du réseau.
