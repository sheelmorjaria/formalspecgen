// Keep the disposable database and long-running queries off the UI thread.
import { PGlite } from "/pg/index.js";

let db;
self.onmessage = async ({data}) => {
  try {
    if (data.setup) {
      db = await PGlite.create();
      await db.exec(data.setup);
      self.postMessage({ready: true});
      return;
    }
    const results = await db.exec(data.query);
    const last = results.at(-1);
    self.postMessage({
      columns: (last?.fields || []).map(f => f.name),
      rows: (last?.rows || []).slice(0, 200),
      count: last?.rows?.length || 0,
      affected: last?.affectedRows || 0,
      statements: results.length
    });
  } catch (error) {
    self.postMessage({error: error.message, startup: !!data.setup});
  }
};
