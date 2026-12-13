# Nocturne — ton clone de Discord

## Lancer le projet dans VS Code
1. Installe Node.js (https://nodejs.org) puis ouvre ce dossier dans VS Code.
2. Copie `.env.example` en `.env` et mets TON email dans `CREATOR_EMAIL`.
3. Terminal VS Code : `npm install` puis `npm start`
4. Ouvre http://localhost:3000

Inscris-toi avec l'email mis dans `CREATOR_EMAIL` : ton compte aura le rôle
Créateur et tous les badges. Sans SMTP, le code à 6 chiffres s'affiche dans le terminal.

## Fonctions
- Inscription : email → code de vérification → pseudo + mot de passe
- Badges (le créateur peut en donner/retirer)
- Serveurs, salons, messages en temps réel
- Lien d'invitation : /invite/CODE
- Vérification de serveur : le propriétaire demande un lien perso (ex: /invite/mon-serveur), le créateur accepte ou refuse
- Panneau Créateur (bouclier) : bannir/débannir, badges, supprimer serveurs, valider les demandes

Les données sont dans `data.json` (créé automatiquement).
