# Debarras

**Le grand ménage de Windows : tu choisis, il range.**
*The big Windows clean-up: you choose, it tidies.* ([English below](#english))

Debarras analyse **tous tes disques** et ton système, puis ouvre une page où tu décides, **élément par élément**, quoi supprimer, quoi déplacer (et où), quels services, tâches, programmes ou applications retirer. Rien ne bouge tant que tu n'as pas tapé `OUI`.

Gratuit, open source (MIT), sans installation, sans compte, sans télémétrie, sans connexion Internet. Un seul fichier PowerShell.

---

## Démarrage rapide

1. Télécharge la dernière version dans [Releases](../../releases) et décompresse-la.
2. Double-clique sur **`Debarras.cmd`** (ou lance `powershell -ExecutionPolicy Bypass -File .\Debarras.ps1`).
3. Accepte la demande d'administrateur. L'analyse ne modifie rien.
4. La page s'ouvre dans ton navigateur. L'affichage **Simple** montre tes disques en graphique et propose des étapes claires ; les choix sans risque sont déjà activés. L'affichage **Avancé** donne la liste complète, élément par élément.
5. Clique sur **Lancer le nettoyage** et relis le résumé. Garde la fenêtre de l'analyse ouverte : elle ouvre une nouvelle fenêtre, où tu tapes `OUI` pour commencer.

Pour lancer le nettoyage plus tard ou relire le code, choisis « Enregistrer un script » dans le résumé, puis fais un clic droit sur `Debarras-Appliquer.ps1` et « Exécuter avec PowerShell ».

> Windows SmartScreen ou ton navigateur peuvent avertir qu'un script téléchargé n'est pas signé : choisis « Conserver » / « Exécuter quand même ». Le code est lisible ici, ligne par ligne.

## Ce que Debarras sait faire

### Fichiers (sur tous les disques)
| Section | Actions |
|---|---|
| Temporaires et restes de Windows (Temp, Windows.old, cache Windows Update, rapports d'erreurs, vidages mémoire, restes de pilotes, FOUND.000…) | Supprimer |
| Caches : Chrome, Edge, Brave, Vivaldi, Opera, Firefox, Discord, VS Code, Slack, Teams, Spotify, npm, Yarn, pnpm, pip, NuGet, Gradle, Cargo, Go, Visual Studio, Unity, Arduino/PlatformIO, shaders DirectX/NVIDIA/AMD/Intel, Steam, Epic, Battle.net, EA | Supprimer |
| Corbeilles de chaque disque | Supprimer |
| Dossiers personnels (Téléchargements, Bureau, Documents, Images, Vidéos, Musique) | Déplacer (Windows est mis à jour pour les retrouver) ou Vider |
| Contenu de ces dossiers (> 100 Mo), un par un | Déplacer ou Supprimer |
| Anciens installateurs et archives dans Téléchargements | Supprimer ou Déplacer |
| Doublons (comparés au complet avec l'original juste avant la suppression) | Supprimer ou Déplacer |
| Gros fichiers (≥ 500 Mo) | Déplacer ou Supprimer |
| Gros dossiers du disque Windows et des autres disques | Déplacer (avec lien sur le disque Windows) ou Supprimer |
| Programmes et données d'applications volumineux | Déplacer avec lien (ils continuent de fonctionner) |

### Système
| Section | Actions |
|---|---|
| Nettoyage de disque Windows complet, WinSxS (DISM, /ResetBase), CompactOS, veille prolongée, anciens points de restauration, journaux d'événements, Prefetch, cache des miniatures, cache DNS, télémétrie, Windows Update | Appliquer |
| Programmes installés | Désinstaller |
| Applications Windows préinstallées (Actualités, Météo, Solitaire, Clipchamp, Candy Crush…) | Désinstaller (pour tous les comptes) |
| Programmes au démarrage | Désactiver ou Supprimer |
| Services non nécessaires, présentés par des questions simples (« Utilises-tu une imprimante ? », Bluetooth, Xbox, accès à distance…) selon le matériel trouvé | Démarrage manuel ou Désactiver |
| Services : souvent inutiles, programmes tiers, autres services Windows | Démarrage manuel, Désactiver ou Supprimer |
| Tâches planifiées : télémétrie Microsoft et programmes tiers | Désactiver ou Supprimer |

## Sécurité et retour en arrière

- **L'analyse est en lecture seule.** Seul le script généré modifie quelque chose, et seulement ce que tu as choisi.
- **Confirmation obligatoire :** le script liste tout et attend `OUI`.
- **Point de restauration** créé avant de commencer (case cochée par défaut).
- **Résumé avant de lancer** : ce qui sera libéré, disque par disque, et une case à cocher de plus si des fichiers personnels vont être supprimés. Les choix délicats (applications préinstallées, Windows.old, services) ne sont jamais activés d'avance.
- **Sauvegardes** dans `%ProgramData%\Debarras\sauvegarde-<date>\` : export `.reg` de chaque service supprimé, XML de chaque tâche supprimée, raccourcis de démarrage retirés, journal complet. Ce dossier n'est modifiable que par les administrateurs.
- **`Restaurer.ps1`** est généré dans ce dossier : il remet les services, tâches, entrées de démarrage et réglages comme avant.
- Les **services vitaux** de Windows (RPC, réseau, son, sécurité, Windows Installer…) ne sont jamais proposés.
- Les déplacements utilisent `robocopy` ; si une copie échoue, l'original n'est pas touché. Un dossier en cours d'utilisation n'est pas déplacé.
- Pendant le vidage des dossiers temporaires et des caches, l'emplacement réel de chaque fichier est vérifié : un lien ou une jonction qui pointe ailleurs n'est suivi que s'il a été créé par un administrateur ou par toi. Un déplacement ne peut jamais viser le dossier de Windows, Program Files ou ProgramData.

**Ce qui ne s'annule pas :** les fichiers supprimés (ils ne passent pas par la corbeille, sinon on ne libérerait rien) et les programmes désinstallés.

## Options de ligne de commande

```powershell
.\Debarras.ps1 -BigFileMB 1000      # seuil des gros fichiers (défaut : 500)
.\Debarras.ps1 -DupMinMB 100        # taille minimale pour les doublons (défaut : 50)
.\Debarras.ps1 -DupMinutes 5         # durée maximale de la recherche de doublons (défaut : 10)
.\Debarras.ps1 -IncludeVirtualDrives  # inclut les disques virtuels ou infonuagiques (Google Drive…)
.\Debarras.ps1 -NoDuplicates        # plus rapide, sans recherche de doublons
.\Debarras.ps1 -SystemDriveOnly     # n'analyse que le disque Windows
```

## Compatibilité

Windows 10 et 11 (x64 et ARM64), Windows PowerShell 5.1 (inclus dans Windows). Fonctionne quel que soit le disque Windows (pas forcément `C:`), la langue de Windows et le compte administrateur utilisé. Les déplacements peuvent aller vers un disque interne, externe ou un partage réseau (`\\NAS\partage`).

## Comment c'est construit

```
src/Scanner.ps1   analyse (parcours rapide en C# compilé à la volée)
src/report.html   page de choix (HTML/CSS/JS sans dépendance)
src/Engine.ps1    moteur qui applique les choix
build.ps1         assemble le tout dans dist/Debarras.ps1
```

```powershell
.\build.ps1 -Version 1.1.1
```

« Lancer le nettoyage » enregistre `Debarras-choix.json`, qui contient seulement des numéros d'éléments et des actions. La fenêtre de l'analyse le lit dans Téléchargements, reprend les chemins et commandes de sa propre analyse, puis lance le moteur. « Enregistrer un script » produit un `Debarras-Appliquer.ps1` autonome. Tout se passe en local.

## Contribuer

Les issues et pull requests sont bienvenues : nouveaux caches à nettoyer, applications à proposer, traductions, corrections. Modifie les fichiers de `src/`, puis lance `build.ps1`. La CI GitHub vérifie la syntaxe et publie les versions à chaque tag `v*`.

## Avertissement

Debarras fait exactement ce que tu lui demandes, y compris supprimer des services ou des dossiers entiers. Lis le résumé avant de taper `OUI`. Logiciel fourni « tel quel », sans garantie (voir [LICENSE](LICENSE)).

Créé par **Francis Côté** ([@frankydoody](https://github.com/frankydoody)), Trois-Rivières, Québec.

---

## English

**Debarras** scans **all your drives** and your system, then opens a local web page where you decide, **item by item**, what to delete, what to move (and where), and which services, scheduled tasks, programs and built-in apps to disable or remove. Nothing changes until you type `OUI` (yes).

Free, open source (MIT), portable, no account, no telemetry, works offline.

**Quick start:** download the latest [release](../../releases), double-click `Debarras.cmd`, accept the admin prompt, review the choices in the page (simple view by default, full list under **Avancé**), click **Lancer le nettoyage**, then type `OUI` in the window that opens. Keep the scan window open until then.

**Features:** temp files and Windows leftovers, browser/dev/game caches, recycle bins on every drive, relocating user folders (Downloads, Desktop, Documents…) with Windows updated to the new location, per-item sorting of large content, old installers, duplicates (fully compared with the original right before deletion), large files and folders on every drive, moving programs with a junction so they keep working, full Disk Cleanup, WinSxS/DISM, CompactOS, hibernation, restore points, event logs, thumbnails, DNS, telemetry, Windows Update, uninstalling programs and bloatware apps, startup entries, services (manual/disable/delete, plus plain-language questions such as "Do you use a printer?") and scheduled tasks. A simple view shows your drives before/after the clean-up as a chart.

**Safety:** read-only scan, mandatory confirmation, restore point, `.reg`/XML backups and a generated `Restaurer.ps1` (restore script) in an admin-only `%ProgramData%\Debarras` folder; links and junctions inside temp and cache folders are never followed. Critical Windows services are never listed. Deleted files and uninstalled programs cannot be restored.

The interface is in French for now; translations are welcome.
