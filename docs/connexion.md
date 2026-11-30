# Pilote v0.2 : connexion sans saisir son mot de passe dans ChatGPT

Le prototype distant utilise le serveur OAuth intégré au SDK MCP 1.26.0, avec enregistrement dynamique de clients publics, code d'autorisation et PKCE S256. Le parcours navigateur utilise Nextcloud Login Flow v2, pas une imitation de l'écran académique.

1. Le client MCP déclenche OAuth et ouvre la page Nuage Connect.
2. L'utilisateur choisit une instance autorisée et indique le dossier dédié qu'il a créé dans Nuage. Il consent à la lecture et au transfert des documents.
3. Il ouvre le véritable écran Nuage dans un nouvel onglet, s'authentifie et accorde l'accès.
4. Il revient sur Nuage Connect et clique sur « J’ai autorisé l’accès — continuer ». Le serveur récupère le mot de passe d'application via le poll Nextcloud, vérifie l'identifiant WebDAV et l'accessibilité du dossier.
5. Retour OAuth vers le client : le client reçoit uniquement les jetons du connecteur. Ceux-ci sont associés à une autorisation distincte, et les outils ne prennent jamais un identifiant de compte en paramètre.

## Configuration opérateur (développement uniquement)

Installer comme dans le README. Copier .env.remote.example vers .env.remote (ignoré par Git). Renseigner une origine HTTPS, les instances Nuage effectivement testées et les URI de retour **exactes** fournies par le client MCP. Les valeurs d'exemple sont fictives ou à confirmer ; ne jamais autoriser un domaine arbitraire ni une URI générique.

Lancer `python -m nuage_connect.remote` ; l'application écoute sur 127.0.0.1:8000. Pour tester en HTTPS, configurer un proxy inverse local avec certificat valide et conservation du Host public. Désactiver les journaux de requêtes et de corps (notamment les URL d'autorisation) au niveau du proxy. Ne pas ouvrir le port Python sur Internet. Le client doit prendre en charge DCR, PKCE S256, scope nuage.read et l'authentification du client public (none). URL MCP : HTTPS_ORIGIN/mcp. Le SDK fournit les métadonnées OAuth et les endpoints d'autorisation, d'enregistrement, d'échange et de révocation.

Ce pilote ne doit pas être exposé au public : il n'est ni déployé ni validé avec ChatGPT ou une instance réelle de Nuage. Utiliser seulement des données fictives. Les sessions et enregistrements clients sont en mémoire du processus unique (aucun stockage persistant) ; mots de passe d'application chiffrés par une clé Fernet également en mémoire. Les autorisations durent au maximum huit heures et les jetons d'accès quinze minutes ; redémarrer efface les sessions locales, mais ne révoque pas automatiquement les mots de passe d'application Nextcloud.

## Déconnexion et limites

La révocation OAuth invalide les jetons de cette autorisation et tente de révoquer le mot de passe d'application côté Nuage. Si cette requête échoue, ou après expiration, annulation, incident ou redémarrage, il faut retirer manuellement l'autorisation Nuage Connect dans les paramètres de sécurité Nextcloud. Un mot de passe d'application peut être plus puissant que le dossier ; la restriction est logicielle. Ne pas confondre lecture seule du connecteur et permission accordée côté Nuage.

Avant production : stockage chiffré persistant avec gestion indépendante des clés, révocation durable avec reprise, protection CSRF/OAuth et audit complet, quotas et rate limiting en amont, tests inter-comptes et end-to-end, surveillance sans données sensibles, validation institutionnelle, politique de confidentialité et licence. Aucun lancement public sans validation.

## Références

- [Nextcloud Login Flow](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/LoginFlow/index.html)
- [Authentification des plugins OpenAI](https://developers.openai.com/plugins/build/auth)
- [SDK MCP Python v1.26.0](https://github.com/modelcontextprotocol/python-sdk/tree/v1.26.0)
