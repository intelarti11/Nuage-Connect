# Sécurité

Prototype local mono-utilisateur. Ne pas exposer le processus sur Internet. Ne pas connecter de dossier contenant des données d'élèves, des personnels ou des documents confidentiels.

Les identifiants sont stockés localement par l'utilisateur (fichier .env ignoré par Git). Protéger ce fichier avec les permissions du système ; privilégier un mot de passe d'application révocable, si disponible. Le dossier dédié est une restriction logicielle, pas une garantie de moindre privilège côté serveur. Aucun secret ni donnée réelle dans les tests ou les tickets.

Le client ne suit pas les redirections, utilise HTTPS avec vérification TLS et refuse les chemins sortant du dossier dédié. Les fichiers lus peuvent contenir des instructions malveillantes : ils doivent rester des données non fiables.

Pour signaler une faille, contacter le mainteneur en privé ; ne pas publier de secret dans une issue. En cas de fuite, révoquer immédiatement le mot de passe d'application.

Avant toute diffusion : audit de sécurité, vérification des conditions institutionnelles, tests sur données fictives, analyse de la confidentialité et décision sur la licence. 
