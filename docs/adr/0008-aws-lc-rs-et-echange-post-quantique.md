# 0008 — aws-lc-rs et échange de clés post-quantique pour le DoH

Date : 2026-12-06 · Statut : proposé · Remplace en partie : [0003](0003-service-et-outil.md) (choix du fournisseur de chiffrement)

## Contexte

Les requêtes DNS disent tout ce que le poste consulte. Un tiers qui enregistre aujourd'hui le trafic vers le serveur DoH pourra le déchiffrer plus tard avec un ordinateur quantique (« récolter maintenant, déchiffrer plus tard »). Seul l'échange de clés est visé : le chiffrement des données (AES-GCM, ChaCha20) résiste déjà.

Le fournisseur `ring` de rustls ne propose que X25519, P-256 et P-384 : aucun groupe ML-KEM. Mesure du 06/12/2026, poignée de main TLS 1.3 vers un serveur Caddy et vers 1.1.1.1 : `ring` négocie **X25519**, `aws-lc-rs` négocie **X25519MLKEM768**. Les navigateurs (Chrome, Firefox, Safari) et Cloudflare utilisent déjà cet hybride.

L'[ADR 0003](0003-service-et-outil.md) avait retenu `ring` « pour compiler sur Windows et en musl sans CMake ni NASM ».

## Décision

- **rustls avec `aws-lc-rs` et `prefer-post-quantum`** à la place de `ring`. D'après le code de rustls 0.23.46, l'ordre par défaut devient X25519MLKEM768, X25519, P-256, P-384 : un serveur qui ne connaît pas ML-KEM reçoit X25519, sans erreur.
- **Pas de fork ni de correctif** : seules les options d'une dépendance déjà présente changent (`Cargo.toml`) et le fournisseur passé à `hyper-rustls` (`src/resolver/https.rs`).
- **TLS 1.2 reste accepté** (voir [0005](0005-hyper-et-runtime-unique.md)) : seul l'échange de clés change.
- **Le post-quantique n'est pas imposé** : un serveur sans ML-KEM répond toujours. Imposer l'hybride casserait les serveurs de secours qui ne l'ont pas encore.

## Alternatives écartées

- **Rester sur `ring`** : aucun ML-KEM, et aucune version prévue.
- **`rustls-post-quantum`** : crate de transition, intégrée depuis à rustls (`prefer-post-quantum`).
- **Imposer ML-KEM seul (sans X25519)** : non hybride, non recommandé tant que ML-KEM est récent.

## Mesures

`make bench`, même machine (macOS, Wi-Fi), avant et après :

| Mesure | Avant | Après |
|---|---|---|
| Binaire `abdnsd` | 1,86 Mio | 2,28 Mio |
| Mémoire au repos (RSS) | 9,2 Mio | 9,8 Mio |
| Mémoire après charge | 10,4 Mio | 11,0 Mio |
| Fils au repos | 4 | 4 |
| Cache : réponses par seconde | 36 189 | 36 708 |
| Cache : processeur par réponse | 16 µs | 15 µs |
| Noms inédits : processeur par requête | 0,46 ms | 0,36 ms |
| Rafale de 30 noms | 86 ms | 85 ms |

Le binaire grossit de 0,42 Mio et la mémoire de 0,6 Mio ; la vitesse ne régresse pas. Selon les priorités d'`AGENTS.md`, la sécurité passe avant la taille.

## Conséquences

- **Compilation** : `aws-lc-sys` compile du C. Compile sans CMake sur macOS (essayé). Windows et Linux musl à confirmer par la CI ; `rustls` active `prebuilt-nasm` pour Windows. Les tickets [#9](https://github.com/abnd-corp/Abdns/issues/9) et [#63](https://github.com/abnd-corp/Abdns/issues/63) en dépendent.
- 9 crates de plus dans `Cargo.lock` (`aws-lc-rs`, `aws-lc-sys`, `cmake`, `jobserver`…). `ring` n'est plus compilé (`cargo tree -i ring --target all` ne trouve rien) ; il reste listé dans `Cargo.lock` comme dépendance facultative de `rustls-webpki`.
- La courbe négociée n'est pas affichée : une ligne dans `abdns check` est possible plus tard.
