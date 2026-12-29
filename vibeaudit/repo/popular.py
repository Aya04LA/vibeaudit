"""Widely used packages: typosquat reference points, and safe to skip registry lookups for."""

POPULAR_NPM = frozenset("""
react react-dom next vue nuxt svelte @sveltejs/kit @angular/core solid-js preact astro express koa fastify hono
lodash underscore ramda axios node-fetch got ky moment dayjs date-fns luxon chalk commander yargs minimist inquirer
ora debug dotenv uuid nanoid zod yup joi valibot typescript vite webpack rollup esbuild parcel turbo nx @babel/core
eslint prettier jest vitest mocha chai cypress playwright @playwright/test puppeteer tailwindcss postcss autoprefixer
sass react-router react-router-dom @tanstack/react-query @tanstack/react-table swr redux @reduxjs/toolkit
react-redux zustand jotai mobx immer rxjs socket.io socket.io-client ws cors helmet body-parser cookie-parser
express-session jsonwebtoken bcrypt bcryptjs passport mongoose sequelize prisma @prisma/client drizzle-orm pg
mysql2 sqlite3 better-sqlite3 redis ioredis nodemailer multer sharp cheerio openai @anthropic-ai/sdk ai stripe
@stripe/stripe-js firebase firebase-admin @supabase/supabase-js @supabase/ssr graphql @apollo/client framer-motion
motion clsx classnames lucide-react react-icons react-hook-form @hookform/resolvers styled-components @emotion/react
@emotion/styled nodemon ts-node tsx concurrently rimraf cross-env glob semver mime qs form-data fs-extra jquery
bootstrap three d3 chart.js recharts marked highlight.js react-native expo electron class-variance-authority
tailwind-merge sonner next-themes cmdk vaul input-otp embla-carousel-react react-day-picker react-resizable-panels
@radix-ui/react-dialog @radix-ui/react-slot @radix-ui/react-dropdown-menu @radix-ui/react-toast tailwindcss-animate
@vitejs/plugin-react @types/node @types/react @types/react-dom lovable-tagger @clerk/clerk-react @clerk/nextjs
next-auth @auth/core resend @sendgrid/mail twilio aws-sdk @aws-sdk/client-s3 @google/generative-ai @google/genai
langchain @langchain/core @langchain/openai pino winston morgan validator sanitize-html dompurify isomorphic-dompurify
""".split())

POPULAR_PYPI = frozenset("""
requests numpy pandas flask django fastapi uvicorn pydantic sqlalchemy psycopg2 psycopg2-binary psycopg boto3
botocore urllib3 certifi idna charset-normalizer six setuptools wheel pip python-dateutil pytz pyyaml jinja2
markupsafe click werkzeug itsdangerous gunicorn celery redis pytest black flake8 mypy isort pylint ruff scipy
scikit-learn matplotlib seaborn tensorflow torch keras transformers openai anthropic langchain langchain-openai
langchain-core httpx aiohttp beautifulsoup4 lxml selenium scrapy pillow opencv-python python-dotenv cryptography
pyjwt bcrypt passlib stripe twilio sendgrid google-cloud-storage google-generativeai firebase-admin supabase
pymongo motor alembic marshmallow attrs rich typer tqdm loguru streamlit gradio dash plotly sympy networkx nltk
spacy tiktoken docker paramiko colorama termcolor tabulate openpyxl pyarrow polars dask joblib protobuf grpcio
websockets starlette jsonschema toml simplejson ujson orjson regex chardet psutil sentry-sdk flask-cors
flask-sqlalchemy flask-login djangorestframework django-cors-headers python-multipart email-validator
""".split())


def normalize(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def _same(a: str, b: str, ecosystem: str) -> bool:
    # PyPI treats `a.b`, `a_b` and `a-b` as one package. npm doesn't: `socket-io` isn't `socket.io`.
    return normalize(a) == normalize(b) if ecosystem != "npm" else a == b


def edit_distance_le1(a: str, b: str) -> bool:
    """True if a and b differ by at most one insert/delete/substitute/adjacent swap."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if la > lb:
        a, b = b, a
    for i in range(len(b)):
        if a == b[:i] + b[i + 1:]:
            return True
    return False


def closest_popular(name: str, ecosystem: str) -> str | None:
    """The popular package `name` is one typo away from (but not equal to), if any."""
    pool = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    n = normalize(name)
    if len(n) < 5 or is_popular(name, ecosystem):
        return None
    for p in sorted(pool):
        pn = normalize(p)
        # Separator tricks: 'reactdom' vs 'react-dom'
        if n.replace("-", "") == pn.replace("-", "") or edit_distance_le1(n, pn):
            return p
    return None


def is_popular(name: str, ecosystem: str) -> bool:
    pool = POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI
    return any(_same(name, p, ecosystem) for p in pool)
