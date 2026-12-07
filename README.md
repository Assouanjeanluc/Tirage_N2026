# Tirage Noel 2026

Application de tirage au sort avec serveur Node.js et données partagées dans PostgreSQL.

## Déploiement Render

Le fichier `render.yaml` définit un service web et une base PostgreSQL dans la région de Francfort. Après avoir poussé le dépôt sur GitHub, créez un Blueprint Render depuis ce dépôt et appliquez le plan proposé.

Au premier démarrage :

1. Ouvrez l'URL Render du service. Elle redirige vers l'administration tant que le compte n'est pas créé.
2. Dans Render, ouvrez le service `tirage-noel-2026`, puis **Environment** et affichez la valeur de `ADMIN_SETUP_KEY`.
3. Saisissez ce code dans l'administration et choisissez un mot de passe d'au moins 10 caractères.
4. Ajoutez chaque participant. Remettez à chacun son code individuel en privé.
5. Ouvrez le jeu, puis partagez l'URL Render avec les participants.

Le code de configuration est requis uniquement pour créer le premier compte administrateur. Les résultats restent côté serveur et chaque participant doit fournir son code personnel pour révéler son tirage.

## Offre gratuite Render

La configuration utilise les plans gratuits pour éviter des frais de service. Le service web peut se mettre en veille après 15 minutes sans trafic. La base PostgreSQL gratuite expire après 30 jours; elle devient inaccessible, puis ses données sont supprimées après une période de grâce de 14 jours. Exportez les données ou passez la base à un plan payant avant expiration si vous devez conserver la partie. Consultez la page [Render Free](https://render.com/docs/free) pour les limites à jour.

## Développement local

1. Installer Node.js 20+ et PostgreSQL.
2. Copier `.env.example` en `.env` et définir `DATABASE_URL`, `ADMIN_SETUP_KEY` et `ADMIN_TOKEN_SECRET` avec des valeurs locales aléatoires.
3. Installer les dépendances avec `npm install`.
4. Lancer le serveur avec `npm start`, puis ouvrir `http://localhost:3000`.