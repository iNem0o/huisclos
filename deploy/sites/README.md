# Ajouter des sites

Caddy importe chaque fichier `*.caddy` de ce répertoire à la racine du
Caddyfile, après les sites fournis. Le répertoire est vide par défaut.

`HUISCLOS_SITES_DIR` indique le dossier de l’hôte que le conteneur monte
dans `/etc/huisclos/sites`. Chaque site peut utiliser le bloc réutilisable
`waf` et les fragments de `/etc/caddy/closed.caddy`. Vérifiez les règles
d’accès de chaque site avant de le rendre accessible.
