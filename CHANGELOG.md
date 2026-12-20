# Changelog

## 1.1.1 (2026-12-20)

- Sécurité : un fichier de choix contenant `"token": true` était accepté sans connaître le jeton de l'analyse. Un site web qui fait télécharger un fichier `Debarras-choix.json` pendant que la fenêtre d'analyse attend pouvait donc proposer ses propres choix ; le résumé et `OUI` restaient obligatoires. Le jeton est maintenant comparé strictement.
- Sécurité : un déplacement ne peut plus viser le dossier de Windows, Program Files ou ProgramData, même par un lien placé en chemin.
- Sécurité : un cache ou un dossier temporaire redirigé vers un autre disque n'est vidé que si le lien a été créé par un administrateur ou par la personne qui lance le nettoyage. Un autre compte ne peut plus faire vider un dossier qui ne lui appartient pas.

## 1.1.0 (2026-12-20)

- Nouvel affichage « Simple », ouvert par défaut : graphique des disques avant et après le nettoyage, étapes à activer d'un clic, graphique de ce qui prend de la place. La liste complète reste dans « Avancé ».
- Services non nécessaires : des questions en langage courant (imprimante, Bluetooth, Xbox, accès à distance…) avec le matériel trouvé sur le PC.
- « Lancer le nettoyage » : plus besoin d'ouvrir PowerShell. La fenêtre de l'analyse reçoit les choix et lance le nettoyage, toujours après `OUI`. Le script autonome reste disponible.
- Résumé avant de lancer, avec une case à cocher si des fichiers personnels vont être supprimés.
- Conseils pour les programmes au démarrage (antivirus, pilotes, synchronisation, lanceurs).
- Plus prudent : aucune application préinstallée ni Windows.old n'est choisie d'avance.
- Le total à libérer ne compte plus deux fois un fichier et le dossier qui le contient.
- Sécurité : sur un PC à plusieurs comptes, un utilisateur pouvait rediriger son dossier temporaire ou un cache vers un autre dossier pour le faire vider par le nettoyage. L'emplacement réel de chaque fichier est maintenant vérifié avant sa suppression.
- Sécurité : les sauvegardes et `Restaurer.ps1` sont dans un dossier que seuls les administrateurs peuvent modifier.

## 1.0.1 (2026-12-20)

- Recherche de doublons beaucoup plus rapide : seuls des échantillons des fichiers de même taille sont lus pendant l'analyse. La comparaison complète avec l'original se fait dans le script généré, juste avant chaque suppression ; à la moindre différence, la copie est gardée.
- La recherche de doublons s'arrête après 10 minutes au maximum (`-DupMinutes`) et peut être passée avec la touche S. Les plus gros fichiers sont comparés en premier.
- Les disques infonuagiques ou virtuels (Google Drive…) sont ignorés, car les lire téléchargeait leur contenu. `-IncludeVirtualDrives` les inclut. Les fichiers présents seulement en ligne (OneDrive) ne sont plus comptés.
- Progression affichée pendant la mesure des gros dossiers. Un disque qui ne répond plus ne bloque plus l'analyse.
- Les doublons qui font partie d'un jeu ou d'un programme sont affichés sans action possible. Un avertissement signale les copies situées sur deux disques différents (sauvegarde probable).
- Corrigé : un même fichier parcouru deux fois (dossier personnel placé sur un autre disque) pouvait être proposé comme son propre doublon.
- Corrigé : les liens durs étaient comptés comme des doublons.
- Corrigé : « Gros programmes installés » ignorait une partie des dossiers Program Files.
- Corrigé : les chemins de plus de 260 caractères n'étaient pas mesurés.
- Les dossiers Temp gardent les fichiers de moins de 24 heures, pour ne pas gêner un programme ouvert ou une installation en cours.
- Corrigé : le Nettoyage de disque complet pouvait vider le dossier Téléchargements lorsque Windows propose cette catégorie, ainsi que la corbeille et Windows.old même s'ils étaient réglés sur « Ignorer ».
- Corrigé : déplacer un fichier pouvait écraser un fichier du même nom à destination.

## 1.0.0 (2026-12-19)

Première version publique.

- Analyse de tous les disques (fixes et amovibles), parcours rapide en C#.
- Page de choix par élément : Ignorer, Supprimer, Déplacer (destination globale ou par élément), Désactiver, Démarrage manuel, Désinstaller, Appliquer.
- Temporaires, restes de Windows, caches (navigateurs, développement, jeux), corbeilles de chaque disque.
- Dossiers personnels relocalisables, tri du contenu un par un, anciens installateurs, doublons vérifiés par SHA-256, gros fichiers et dossiers.
- Déplacement de programmes et données d'applications avec lien (jonction).
- Services (manuel, désactiver, supprimer avec sauvegarde .reg), programmes au démarrage, tâches planifiées, programmes installés, applications préinstallées.
- Options système : Nettoyage de disque complet, DISM, /ResetBase, CompactOS, veille prolongée, points de restauration, journaux, Prefetch, miniatures, DNS, télémétrie, Windows Update.
- Point de restauration, sauvegardes, journal et script de restauration générés à chaque exécution.
