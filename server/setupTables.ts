import { db } from './db';
import * as schema from '@shared/schema';

async function createTables() {
  try {
    console.log('Creating tables...');
    await db.run(schema.users.create());
    await db.run(schema.workers.create());
    await db.run(schema.sessions.create());
    console.log('All tables created successfully!');
  } catch (error) {
    console.error('Error creating tables:', error);
  } finally {
    process.exit(0);
  }
}

createTables();
