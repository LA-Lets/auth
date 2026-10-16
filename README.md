# auth

Set the PostgreSQL connection string before starting the API:

```bash
export DATABASE_URL="postgresql+psycopg://user:password@localhost:5432/auth"
export JWT_SECRET="replace-with-a-long-random-secret"
uvicorn app.main:app --reload
```

`DATABASE_URL` is required; SQLite is not supported.