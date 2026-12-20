# Personnaliser le portail

Sans `HUISCLOS_BRAND_DIR`, le portail utilise l’identité visuelle de Huisclos.
Pour changer le logo ou les couleurs, placez `brand.json` et les ressources
associées hors du dépôt. Le dossier [examples/brand](../../examples/brand/)
fournit un exemple dans les sources.

Définissez `HUISCLOS_BRAND_DIR=/srv/huisclos/brand` en adaptant le chemin.
Le conteneur monte ce répertoire en lecture seule dans `/etc/huisclos/brand`.
La configuration active alors `brand_dir`. Si le thème est invalide,
le chargement échoue.
