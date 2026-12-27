import { createApp } from './app.js';
import { getEnv } from './config/env.js';

const env = getEnv();
const app = createApp();

app.listen(env.API_PORT, env.API_HOST, () => {
  console.log(
    `Dtonpay API listening on http://${env.API_HOST}:${env.API_PORT} (NODE_ENV=${env.NODE_ENV})`,
  );
  console.log(`OpenAPI spec available at http://localhost:${env.API_PORT}/api/docs.json`);
});
