"""
One-time data migration from SQLite to Excel backend.

Usage:
  python migrate_sqlite_to_excel.py
  python migrate_sqlite_to_excel.py --sqlite-path instance/auction.db --excel-path cais_data_records.xlsx
  python migrate_sqlite_to_excel.py --mode replace

Modes:
  upsert (default): insert missing IDs, update existing IDs.
  replace: recreate the Excel workbook from SQLite data.
"""

import argparse
import os
import sqlite3
from dataclasses import dataclass

from flask import Flask

from models import db, User, Auction, Bid, AuditLog


@dataclass
class TableSpec:
    sqlite_table: str
    model_cls: type
    id_field: str
    fields: tuple


TABLE_SPECS = (
    TableSpec(
        sqlite_table='users',
        model_cls=User,
        id_field='user_id',
        fields=(
            'user_id', 'username', 'email', 'password_hash', 'public_key',
            'encrypted_private_key', 'is_admin', 'created_at'
        ),
    ),
    TableSpec(
        sqlite_table='auctions',
        model_cls=Auction,
        id_field='auction_id',
        fields=(
            'auction_id', 'title', 'description', 'starting_price', 'start_time',
            'end_time', 'status', 'created_by', 'created_at'
        ),
    ),
    TableSpec(
        sqlite_table='bids',
        model_cls=Bid,
        id_field='bid_id',
        fields=(
            'bid_id', 'auction_id', 'user_id', 'commitment_hash', 'actual_bid',
            'nonce', 'signature', 'revealed', 'is_valid', 'created_at'
        ),
    ),
    TableSpec(
        sqlite_table='audit_log',
        model_cls=AuditLog,
        id_field='log_id',
        fields=(
            'log_id', 'action', 'user_id', 'auction_id', 'timestamp', 'encrypted_log_entry'
        ),
    ),
)


BOOL_FIELDS = {'is_admin', 'revealed', 'is_valid'}
INT_FIELDS = {'user_id', 'auction_id', 'bid_id', 'log_id', 'created_by'}
FLOAT_FIELDS = {'starting_price', 'actual_bid'}


def parse_args():
    parser = argparse.ArgumentParser(description='Migrate SQLite data to Excel backend.')
    parser.add_argument(
        '--sqlite-path',
        default=os.path.join('instance', 'auction.db'),
        help='Path to source SQLite database (default: instance/auction.db)',
    )
    parser.add_argument(
        '--excel-path',
        default='cais_data_records.xlsx',
        help='Path to destination Excel database (default: cais_data_records.xlsx)',
    )
    parser.add_argument(
        '--mode',
        choices=('upsert', 'replace'),
        default='upsert',
        help='Migration mode: upsert (default) or replace.',
    )
    return parser.parse_args()


def normalize_value(field_name, value):
    if value is None:
        return None

    if field_name in BOOL_FIELDS:
        return bool(value)

    if field_name in INT_FIELDS:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    if field_name in FLOAT_FIELDS:
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    return value


def load_sqlite_rows(sqlite_path, table_name, expected_fields):
    conn = sqlite3.connect(sqlite_path)
    conn.row_factory = sqlite3.Row

    try:
        cur = conn.cursor()
        cur.execute(f'SELECT * FROM {table_name}')
        rows = []
        for row in cur.fetchall():
            row_dict = {}
            for field in expected_fields:
                row_dict[field] = normalize_value(field, row[field] if field in row.keys() else None)
            rows.append(row_dict)
        return rows
    finally:
        conn.close()


def migrate(sqlite_path, excel_path, mode):
    if not os.path.exists(sqlite_path):
        raise FileNotFoundError(f'SQLite database not found: {sqlite_path}')

    if mode == 'replace' and os.path.exists(excel_path):
        os.remove(excel_path)

    app = Flask(__name__)
    app.config['EXCEL_DATABASE_PATH'] = excel_path
    db.init_app(app)

    summary = {}

    with app.app_context():
        db.create_all()

        for spec in TABLE_SPECS:
            rows = load_sqlite_rows(sqlite_path, spec.sqlite_table, spec.fields)
            inserted = 0
            updated = 0

            for row in rows:
                row_id = row.get(spec.id_field)
                if row_id is None:
                    continue

                existing = db.session.get(spec.model_cls, row_id)
                if existing is None:
                    db.session.add(spec.model_cls(**row))
                    inserted += 1
                else:
                    for field in spec.fields:
                        setattr(existing, field, row.get(field))
                    updated += 1

            db.session.commit()
            summary[spec.sqlite_table] = {
                'source_rows': len(rows),
                'inserted': inserted,
                'updated': updated,
            }

    return summary


def print_summary(sqlite_path, excel_path, mode, summary):
    print('SQLite -> Excel migration completed.')
    print(f'Mode: {mode}')
    print(f'Source SQLite: {sqlite_path}')
    print(f'Target Excel: {excel_path}')
    print('Per-table summary:')
    for table_name, stats in summary.items():
        print(
            f'  - {table_name}: '
            f"source={stats['source_rows']} inserted={stats['inserted']} updated={stats['updated']}"
        )


if __name__ == '__main__':
    args = parse_args()
    report = migrate(args.sqlite_path, args.excel_path, args.mode)
    print_summary(args.sqlite_path, args.excel_path, args.mode, report)
