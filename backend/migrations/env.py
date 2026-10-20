from alembic import context
from sqlalchemy import create_engine

config = context.config
if context.is_offline_mode():
    raise RuntimeError("Use the reviewed online migration command for this local database")
engine = create_engine(config.get_main_option("sqlalchemy.url"))
with engine.connect() as connection:
    context.configure(connection=connection, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()
engine.dispose()
