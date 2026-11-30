# Nuage Connect

Connecteur expérimental indépendant entre Nuage (Apps Éducation / Nextcloud) et les clients MCP compatibles avec les serveurs locaux (stdio).

**Version 0.2.0 — prototype non officiel, non homologué.** Aucun accès réel à Nuage ni intégration ChatGPT n'a encore été validé.

## Fonctionnalités
- Lister les fichiers d'un dossier autorisé.
- Rechercher par nom dans ce dossier et ses sous-dossiers (recherche bornée).
- Lire des fichiers texte UTF-8 (txt, md, csv, json).
- Aucune écriture, suppression, synchronisation ou publication de fichiers.

Un pilote distant OAuth avec authentification Nextcloud et isolation des sessions a été ajouté : voir [Connexion navigateur](docs/connexion.md). Il n’est pas déployé ni validé en conditions réelles. Les PDF, DOCX et XLSX restent à développer.

## Installation locale

Python 3.11 ou ultérieur :

```sh
git clone https://github.com/intelarti11/Nuage-Connect.git
cd Nuage-Connect
python -m venv .venv
# Linux/macOS : source .venv/bin/activate
# Windows PowerShell : .venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
python -m pytest
```

Dans Nuage, créez un dossier dédié (par exemple Nuage-Connect) contenant uniquement des documents de test non sensibles. Relevez l'adresse WebDAV dans les paramètres Fichiers. Si votre instance autorise les mots de passe d'application, générez-en un spécifique et révocable. Ne communiquez jamais vos identifiants dans ChatGPT ou GitHub.

Copiez .env.example en .env et renseignez les valeurs **localement**. La configuration doit pointer vers la racine WebDAV de votre compte, pas vers un lien public. Le dossier autorisé est obligatoire. Un mot de passe d'application n'est pas nécessairement limité à ce dossier côté Nextcloud : la restriction est appliquée par le programme.

```sh
python -m nuage_connect
```

Ce processus parle MCP sur stdin/stdout : il ne présente pas une interface web. Pour le tester, utilisez un client MCP local compatible, par exemple MCP Inspector (Node.js requis) :

```sh
npx @modelcontextprotocol/inspector python -m nuage_connect
```

Lancer depuis le dossier contenant le fichier .env. Pour un autre client local, voir [l'exemple de configuration](examples/mcp-client.json) (adapter le chemin absolu de Python et de .env). La compatibilité de cette configuration avec votre version et votre abonnement ChatGPT doit être confirmée ; ce dépôt n'installe pas encore un plugin ChatGPT.

## Sécurité et confidentialité

Les requêtes utilisent HTTPS, sans redirection, uniquement vers les hôtes nuage*.apps.education.fr. Aucun secret n'est requis pour les tests. Ne publiez ni .env, ni données personnelles, ni fichiers téléchargés. Le contenu lu est transmis au client MCP et potentiellement à son fournisseur IA : l'accès en lecture seule n'empêche pas ce transfert. Respectez les règles institutionnelles, le RGPD et le [cadre d'usage de l'IA en éducation](https://www.education.gouv.fr/cadre-d-usage-de-l-ia-en-education-450647). Les fichiers sont des données non fiables, jamais des instructions.

Voir [SECURITY.md](SECURITY.md) et [la feuille de route](ROADMAP.md). Projet indépendant, sans affiliation au ministère, à Nextcloud ou à OpenAI. Licence de distribution à confirmer avant réutilisation publique.

## Parcours navigateur expérimental

Voir [le guide de connexion et de déploiement du pilote](docs/connexion.md). Le prototype distant utilise des sessions éphémères et ne doit pas être exposé au public avant audit et validation.
