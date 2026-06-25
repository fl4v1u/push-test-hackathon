# Handy Push Web App

Diese App sendet Web-Push-Benachrichtigungen ohne OneSignal.

## Start

```bash
node server.js
```

Dann im Browser öffnen:

```text
http://localhost:3000
```

## Wichtig fuer das Handy

Web Push funktioniert auf dem Handy nur in einem sicheren Kontext:

- Lokal auf deinem Computer geht `http://localhost:3000`.
- Auf einem Handy brauchst du eine echte `https://` Adresse, zum Beispiel ueber Deployment oder einen HTTPS-Tunnel.
- iPhone/iOS: Die HTTPS-Seite in Safari öffnen, teilen, `Zum Home-Bildschirm`, danach die App vom Home-Bildschirm starten und Push aktivieren.
- Android/Chrome: Die HTTPS-Seite öffnen, Push aktivieren, Test senden.

## Dateien

- `server.js`: Backend, VAPID-Key-Erzeugung, Abo-Speicherung und Push-Versand.
- `index.html`: Frontend zum Aktivieren und Senden.
- `service-worker.js`: Empfaengt Push-Nachrichten und zeigt Notifications.
- `subscriptions.json`: Wird automatisch erstellt, sobald ein Handy Push aktiviert.
- `vapid-keys.json`: Wird automatisch erstellt. Diese Datei behalten, sonst muessen alle Handys neu abonnieren.

## Deployment-Hinweis

Wenn du die App online stellst, kopiere den gesamten Ordner auf einen Node.js-Host und starte `node server.js`. Wichtig ist, dass die Seite danach ueber HTTPS erreichbar ist.
