import { appRoot } from "@prisma/composer";
import { bucket, rawPostgres } from "@prisma/composer-prisma-cloud";
import webService from "./src/service.ts";

export default appRoot("dizzy-lilac-bat", ({ provision }) => {
  const db = provision(rawPostgres({ name: "database" }));
  const store = provision(bucket({ name: "uploads" }));
  provision(webService, { deps: { db, store } });
});
