"""
Excel-backed data layer for the Cryptographic Auction System.

This module replaces SQLAlchemy with openpyxl while preserving the current
application-facing model/query/session usage patterns used by app.py.
"""

from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timezone
from contextlib import contextmanager
from weakref import WeakSet

from openpyxl import Workbook, load_workbook

try:
    import msvcrt
except ImportError:  # pragma: no cover
    msvcrt = None


def _utcnow():
    return datetime.now(timezone.utc)


class SortOrder:
    def __init__(self, field_name, reverse=False):
        self.field_name = field_name
        self.reverse = reverse


class Field:
    def __init__(self, name):
        self.name = name

    def desc(self):
        return SortOrder(self.name, reverse=True)

    def asc(self):
        return SortOrder(self.name, reverse=False)


class QueryDescriptor:
    def __get__(self, instance, owner):
        return Query(owner)


def _coerce_from_excel(value, data_type):
    if value is None:
        return None

    if data_type == 'int':
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    if data_type == 'float':
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    if data_type == 'bool':
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in ('true', '1', 'yes', 'y'):
                return True
            if normalized in ('false', '0', 'no', 'n'):
                return False
        return bool(value)

    if data_type == 'datetime':
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value)
            except ValueError:
                return None
        return None

    return value


def _coerce_to_excel(value, data_type):
    if value is None:
        return None

    if data_type == 'int':
        return int(value)

    if data_type == 'float':
        return float(value)

    if data_type == 'bool':
        return bool(value)

    if data_type == 'datetime':
        if isinstance(value, datetime):
            # Excel does not support timezone-aware datetimes directly.
            return value.isoformat()
        return str(value)

    return value


class ExcelStore:
    def __init__(self, file_path):
        self.file_path = file_path
        self.lock = threading.RLock()
        self.lock_file_path = f'{file_path}.lock'

    @contextmanager
    def _process_lock(self, timeout=5.0, poll_interval=0.05):
        """
        Best-effort inter-process lock (Windows) to prevent concurrent workbook
        writes from multiple Flask processes (for example, debug reloader).
        """
        if msvcrt is None:
            yield
            return

        lock_dir = os.path.dirname(self.lock_file_path)
        if lock_dir:
            os.makedirs(lock_dir, exist_ok=True)

        lock_fh = open(self.lock_file_path, 'a+b')
        deadline = time.time() + timeout

        try:
            while True:
                try:
                    lock_fh.seek(0)
                    msvcrt.locking(lock_fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.time() >= deadline:
                        raise
                    time.sleep(poll_interval)

            yield
        finally:
            try:
                lock_fh.seek(0)
                msvcrt.locking(lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            lock_fh.close()

    def _save_workbook(self, wb, retries=12, base_wait=0.05):
        """
        Retry saves to tolerate transient Windows file-lock races.
        """
        last_error = None
        for attempt in range(retries):
            try:
                wb.save(self.file_path)
                return
            except PermissionError as exc:
                last_error = exc
                if attempt == retries - 1:
                    raise
                time.sleep(base_wait * (attempt + 1))

        if last_error:
            raise last_error

    def ensure_workbook(self, model_classes):
        with self.lock, self._process_lock():
            directory = os.path.dirname(self.file_path)
            if directory:
                os.makedirs(directory, exist_ok=True)

            if not os.path.exists(self.file_path):
                wb = Workbook()
                wb.remove(wb.active)
                for model_cls in model_classes:
                    ws = wb.create_sheet(model_cls.__sheet_name__)
                    ws.append(list(model_cls.__fields__))
                self._save_workbook(wb)
                wb.close()
                return

            wb = load_workbook(self.file_path)
            changed = False
            for model_cls in model_classes:
                sheet_name = model_cls.__sheet_name__
                expected = list(model_cls.__fields__)

                if sheet_name not in wb.sheetnames:
                    ws = wb.create_sheet(sheet_name)
                    ws.append(expected)
                    changed = True
                    continue

                ws = wb[sheet_name]
                if ws.max_row < 1:
                    ws.append(expected)
                    changed = True
                    continue

                current_header = [cell.value for cell in ws[1][:len(expected)]]
                if current_header != expected:
                    for idx, col_name in enumerate(expected, start=1):
                        if ws.cell(row=1, column=idx).value != col_name:
                            ws.cell(row=1, column=idx, value=col_name)
                            changed = True

            if changed:
                self._save_workbook(wb)
            wb.close()

    def read_rows(self, model_cls):
        with self.lock, self._process_lock():
            wb = load_workbook(self.file_path, data_only=True)
            ws = wb[model_cls.__sheet_name__]
            rows = []

            fields = list(model_cls.__fields__)
            types = model_cls.__field_types__
            for raw_row in ws.iter_rows(min_row=2, max_col=len(fields), values_only=True):
                if raw_row is None or all(v is None for v in raw_row):
                    continue

                row = {}
                for idx, field in enumerate(fields):
                    row[field] = _coerce_from_excel(
                        raw_row[idx] if idx < len(raw_row) else None,
                        types.get(field)
                    )
                rows.append(row)

            wb.close()
            return rows

    def get_row_by_id(self, model_cls, row_id):
        try:
            target_id = int(row_id)
        except (TypeError, ValueError):
            return None

        for row in self.read_rows(model_cls):
            if row.get(model_cls.__id_field__) == target_id:
                return row
        return None

    def insert_row(self, model_cls, row_data):
        with self.lock, self._process_lock():
            wb = load_workbook(self.file_path)
            ws = wb[model_cls.__sheet_name__]

            fields = list(model_cls.__fields__)
            id_field = model_cls.__id_field__
            id_col = fields.index(id_field) + 1

            max_id = 0
            for (raw_id,) in ws.iter_rows(min_row=2, min_col=id_col, max_col=id_col, values_only=True):
                current = _coerce_from_excel(raw_id, 'int')
                if current and current > max_id:
                    max_id = current

            next_id = row_data.get(id_field)
            if next_id is None:
                next_id = max_id + 1
            next_id = int(next_id)

            new_row = dict(row_data)
            new_row[id_field] = next_id

            ws.append([
                _coerce_to_excel(new_row.get(field), model_cls.__field_types__.get(field))
                for field in fields
            ])

            self._save_workbook(wb)
            wb.close()
            return next_id

    def update_row_by_id(self, model_cls, row_id, row_data):
        try:
            target_id = int(row_id)
        except (TypeError, ValueError):
            return False

        with self.lock, self._process_lock():
            wb = load_workbook(self.file_path)
            ws = wb[model_cls.__sheet_name__]

            fields = list(model_cls.__fields__)
            field_to_col = {name: idx + 1 for idx, name in enumerate(fields)}
            id_col = field_to_col[model_cls.__id_field__]

            target_row = None
            for row_idx in range(2, ws.max_row + 1):
                current_id = _coerce_from_excel(ws.cell(row=row_idx, column=id_col).value, 'int')
                if current_id == target_id:
                    target_row = row_idx
                    break

            if target_row is None:
                wb.close()
                return False

            for field, value in row_data.items():
                col_idx = field_to_col.get(field)
                if col_idx is None:
                    continue
                ws.cell(
                    row=target_row,
                    column=col_idx,
                    value=_coerce_to_excel(value, model_cls.__field_types__.get(field))
                )

            self._save_workbook(wb)
            wb.close()
            return True

    def delete_row_by_id(self, model_cls, row_id):
        try:
            target_id = int(row_id)
        except (TypeError, ValueError):
            return False

        with self.lock, self._process_lock():
            wb = load_workbook(self.file_path)
            ws = wb[model_cls.__sheet_name__]

            fields = list(model_cls.__fields__)
            id_col = fields.index(model_cls.__id_field__) + 1

            target_row = None
            for row_idx in range(2, ws.max_row + 1):
                current_id = _coerce_from_excel(ws.cell(row=row_idx, column=id_col).value, 'int')
                if current_id == target_id:
                    target_row = row_idx
                    break

            if target_row is None:
                wb.close()
                return False

            ws.delete_rows(target_row, 1)
            self._save_workbook(wb)
            wb.close()
            return True


class ExcelSession:
    def __init__(self, db_obj):
        self._db = db_obj
        self._pending_add = []
        self._tracked = WeakSet()

    def add(self, obj):
        if not isinstance(obj, BaseModel):
            raise TypeError('Only BaseModel instances can be added')
        if not obj._persisted and obj not in self._pending_add:
            self._pending_add.append(obj)
        self.track(obj)

    def track(self, obj):
        if isinstance(obj, BaseModel):
            self._tracked.add(obj)

    def get(self, model_cls, row_id):
        row = self._db._get_row(model_cls, row_id)
        if row is None:
            return None
        obj = model_cls.from_row(row)
        self.track(obj)
        return obj

    def delete(self, obj):
        if not isinstance(obj, BaseModel):
            raise TypeError('Only BaseModel instances can be deleted')
        if obj._persisted:
            self._db._delete_row(obj.__class__, getattr(obj, obj.__id_field__))
            object.__setattr__(obj, '_persisted', False)
        if obj in self._pending_add:
            self._pending_add.remove(obj)

    def commit(self):
        while self._pending_add:
            obj = self._pending_add.pop(0)
            if obj._persisted:
                continue
            new_id = self._db._insert_row(obj.__class__, obj.to_row())
            object.__setattr__(obj, obj.__id_field__, new_id)
            object.__setattr__(obj, '_persisted', True)
            obj._dirty_fields.clear()
            self.track(obj)

        for obj in list(self._tracked):
            if not obj._persisted:
                continue
            if not obj._dirty_fields:
                continue
            self._db._update_row(obj.__class__, getattr(obj, obj.__id_field__), obj.to_row())
            obj._dirty_fields.clear()


class ExcelDB:
    def __init__(self):
        default_path = os.path.join(os.path.dirname(__file__), 'cais_data_records.xlsx')
        self._store = ExcelStore(default_path)
        self._models = []
        self.session = ExcelSession(self)

    def init_app(self, app):
        file_path = app.config.get('EXCEL_DATABASE_PATH')
        if not file_path:
            file_path = os.path.join(app.root_path, 'cais_data_records.xlsx')
        self._store = ExcelStore(file_path)
        self.create_all()

    def register_model(self, model_cls):
        if model_cls not in self._models:
            self._models.append(model_cls)
            model_cls._db = self

    def create_all(self):
        self._store.ensure_workbook(self._models)

    def _all_rows(self, model_cls):
        self.create_all()
        return self._store.read_rows(model_cls)

    def _get_row(self, model_cls, row_id):
        self.create_all()
        return self._store.get_row_by_id(model_cls, row_id)

    def _insert_row(self, model_cls, row_data):
        self.create_all()
        return self._store.insert_row(model_cls, row_data)

    def _update_row(self, model_cls, row_id, row_data):
        self.create_all()
        return self._store.update_row_by_id(model_cls, row_id, row_data)

    def _delete_row(self, model_cls, row_id):
        self.create_all()
        return self._store.delete_row_by_id(model_cls, row_id)


class Query:
    def __init__(self, model_cls, rows=None):
        self.model_cls = model_cls
        self._rows = rows

    def _db(self):
        db_obj = getattr(self.model_cls, '_db', None)
        if db_obj is None:
            raise RuntimeError('Model is not registered with the data backend')
        return db_obj

    def _resolved_rows(self):
        if self._rows is None:
            self._rows = self._db()._all_rows(self.model_cls)
        return list(self._rows)

    def filter_by(self, **kwargs):
        filtered = []
        for row in self._resolved_rows():
            matches = True
            for key, value in kwargs.items():
                data_type = self.model_cls.__field_types__.get(key)
                normalized_value = _coerce_from_excel(value, data_type)
                if row.get(key) != normalized_value:
                    matches = False
                    break
            if matches:
                filtered.append(row)
        return Query(self.model_cls, filtered)

    def order_by(self, clause):
        rows = self._resolved_rows()

        if isinstance(clause, SortOrder):
            field_name = clause.field_name
            reverse = clause.reverse
        elif isinstance(clause, Field):
            field_name = clause.name
            reverse = False
        else:
            raise TypeError('Unsupported order clause')

        non_null = [row for row in rows if row.get(field_name) is not None]
        null_rows = [row for row in rows if row.get(field_name) is None]

        def sort_key(row):
            value = row.get(field_name)

            if isinstance(value, datetime):
                # Migrated datasets can contain a mix of naive and timezone-aware
                # datetimes. Normalize to UTC timestamps before comparison.
                if value.tzinfo is None:
                    value = value.replace(tzinfo=timezone.utc)
                return (0, value.timestamp())

            if isinstance(value, (int, float, bool)):
                return (1, float(value))

            if isinstance(value, str):
                return (2, value)

            return (3, str(value))

        non_null.sort(key=sort_key, reverse=reverse)
        return Query(self.model_cls, non_null + null_rows)

    def limit(self, count):
        try:
            n = max(int(count), 0)
        except (TypeError, ValueError):
            n = 0
        return Query(self.model_cls, self._resolved_rows()[:n])

    def all(self):
        db_obj = self._db()
        out = []
        for row in self._resolved_rows():
            obj = self.model_cls.from_row(row)
            db_obj.session.track(obj)
            out.append(obj)
        return out

    def first(self):
        rows = self._resolved_rows()
        if not rows:
            return None
        db_obj = self._db()
        obj = self.model_cls.from_row(rows[0])
        db_obj.session.track(obj)
        return obj

    def count(self):
        return len(self._resolved_rows())


class BaseModel:
    query = QueryDescriptor()
    _db = None

    __sheet_name__ = ''
    __id_field__ = ''
    __fields__ = ()
    __field_types__ = {}
    __defaults__ = {}

    def __init__(self, **kwargs):
        object.__setattr__(self, '_persisted', False)
        object.__setattr__(self, '_dirty_fields', set())

        for field in self.__fields__:
            if field in kwargs:
                value = kwargs[field]
            elif field in self.__defaults__:
                default = self.__defaults__[field]
                value = default() if callable(default) else default
            else:
                value = None
            object.__setattr__(self, field, value)

    def __setattr__(self, name, value):
        if name in self.__fields__:
            old_value = self.__dict__.get(name)
            object.__setattr__(self, name, value)
            if self.__dict__.get('_persisted', False) and old_value != value:
                self._dirty_fields.add(name)
            return
        object.__setattr__(self, name, value)

    @classmethod
    def from_row(cls, row):
        obj = cls(**row)
        object.__setattr__(obj, '_persisted', True)
        obj._dirty_fields.clear()
        return obj

    def to_row(self):
        return {field: getattr(self, field, None) for field in self.__fields__}


db = ExcelDB()


class User(BaseModel):
    __sheet_name__ = 'Users'
    __id_field__ = 'user_id'
    __fields__ = (
        'user_id', 'username', 'email', 'password_hash', 'public_key',
        'encrypted_private_key', 'is_admin', 'created_at'
    )
    __field_types__ = {
        'user_id': 'int',
        'username': 'str',
        'email': 'str',
        'password_hash': 'str',
        'public_key': 'str',
        'encrypted_private_key': 'str',
        'is_admin': 'bool',
        'created_at': 'datetime',
    }
    __defaults__ = {
        'is_admin': False,
        'created_at': _utcnow,
    }

    user_id = Field('user_id')
    username = Field('username')
    email = Field('email')
    password_hash = Field('password_hash')
    public_key = Field('public_key')
    encrypted_private_key = Field('encrypted_private_key')
    is_admin = Field('is_admin')
    created_at = Field('created_at')

    @property
    def auctions(self):
        return Auction.query.filter_by(created_by=self.user_id).all()

    @property
    def bids(self):
        return Bid.query.filter_by(user_id=self.user_id).all()

    def __repr__(self):
        return f'<User {self.username}>'


class Auction(BaseModel):
    __sheet_name__ = 'Auctions'
    __id_field__ = 'auction_id'
    __fields__ = (
        'auction_id', 'title', 'description', 'starting_price', 'start_time',
        'end_time', 'status', 'created_by', 'created_at'
    )
    __field_types__ = {
        'auction_id': 'int',
        'title': 'str',
        'description': 'str',
        'starting_price': 'float',
        'start_time': 'datetime',
        'end_time': 'datetime',
        'status': 'str',
        'created_by': 'int',
        'created_at': 'datetime',
    }
    __defaults__ = {
        'starting_price': 0.0,
        'status': 'bidding',
        'created_at': _utcnow,
    }

    auction_id = Field('auction_id')
    title = Field('title')
    description = Field('description')
    starting_price = Field('starting_price')
    start_time = Field('start_time')
    end_time = Field('end_time')
    status = Field('status')
    created_by = Field('created_by')
    created_at = Field('created_at')

    @property
    def creator(self):
        if self.created_by is None:
            return None
        return self._db.session.get(User, self.created_by)

    @property
    def bids(self):
        return Bid.query.filter_by(auction_id=self.auction_id).all()

    def __repr__(self):
        return f'<Auction {self.title} [{self.status}]>'


class Bid(BaseModel):
    __sheet_name__ = 'Bids'
    __id_field__ = 'bid_id'
    __fields__ = (
        'bid_id', 'auction_id', 'user_id', 'commitment_hash', 'actual_bid',
        'nonce', 'signature', 'revealed', 'is_valid', 'created_at'
    )
    __field_types__ = {
        'bid_id': 'int',
        'auction_id': 'int',
        'user_id': 'int',
        'commitment_hash': 'str',
        'actual_bid': 'float',
        'nonce': 'str',
        'signature': 'str',
        'revealed': 'bool',
        'is_valid': 'bool',
        'created_at': 'datetime',
    }
    __defaults__ = {
        'revealed': False,
        'created_at': _utcnow,
    }

    bid_id = Field('bid_id')
    auction_id = Field('auction_id')
    user_id = Field('user_id')
    commitment_hash = Field('commitment_hash')
    actual_bid = Field('actual_bid')
    nonce = Field('nonce')
    signature = Field('signature')
    revealed = Field('revealed')
    is_valid = Field('is_valid')
    created_at = Field('created_at')

    @property
    def bidder(self):
        if self.user_id is None:
            return None
        return self._db.session.get(User, self.user_id)

    @property
    def auction(self):
        if self.auction_id is None:
            return None
        return self._db.session.get(Auction, self.auction_id)

    def __repr__(self):
        return f'<Bid {self.bid_id} auction={self.auction_id} revealed={self.revealed}>'


class AuditLog(BaseModel):
    __sheet_name__ = 'AuditLogs'
    __id_field__ = 'log_id'
    __fields__ = (
        'log_id', 'action', 'user_id', 'auction_id', 'timestamp', 'encrypted_log_entry'
    )
    __field_types__ = {
        'log_id': 'int',
        'action': 'str',
        'user_id': 'int',
        'auction_id': 'int',
        'timestamp': 'datetime',
        'encrypted_log_entry': 'str',
    }
    __defaults__ = {
        'timestamp': _utcnow,
    }

    log_id = Field('log_id')
    action = Field('action')
    user_id = Field('user_id')
    auction_id = Field('auction_id')
    timestamp = Field('timestamp')
    encrypted_log_entry = Field('encrypted_log_entry')

    def __repr__(self):
        return f'<AuditLog {self.action} @ {self.timestamp}>'


db.register_model(User)
db.register_model(Auction)
db.register_model(Bid)
db.register_model(AuditLog)
