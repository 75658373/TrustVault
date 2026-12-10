import { loadConfig } from '../config.js';
import { openDatabase, runMigrations } from './database.js';

const config = loadConfig();
const db = openDatabase(config.dbPath);
const applied = runMigrations(db);
db.close();

if (applied.length === 0) {
  console.log('Migrations up to date.');
} else {
  console.log('Applied migrations:', applied.join(', '));
}
