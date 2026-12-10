"""Create an administrator in the configured database after migration."""
from getpass import getpass
from uuid import uuid4

from argon2 import PasswordHasher
from sqlalchemy.exc import IntegrityError

from .db import Session, User


def create_admin(email: str, password: str) -> None:
    email = email.strip().lower()
    if '@' not in email or not 5 <= len(email) <= 254:
        raise ValueError('Enter a valid email address.')
    if not 12 <= len(password) <= 256:
        raise ValueError('Use a password of 12 to 256 characters.')
    with Session() as db:
        db.add(User(id=str(uuid4()), email=email, password=PasswordHasher().hash(password), role='SUPER_ADMIN'))
        try:
            db.commit()
        except IntegrityError as exc:
            raise ValueError('An account with this email already exists.') from exc


if __name__ == '__main__':
    email = input('Administrator email: ')
    password = getpass('New administrator password: ')
    if password != getpass('Confirm password: '):
        raise SystemExit('Passwords do not match.')
    try:
        create_admin(email, password)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    print('Administrator created.')
