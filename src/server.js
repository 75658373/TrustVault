import { createApp } from './app.js';

const { app, db, config } = createApp();

const server = app.listen(config.port, config.host, () => {
  console.log(`TrustVault listening on http://${config.host}:${config.port} (${config.nodeEnv})`);
});

function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
