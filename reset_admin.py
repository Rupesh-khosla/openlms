import sqlite3
from openlms.security import hash_password

# Update admin password to admin123
new_hash = hash_password('admin123')
print('New hash:', new_hash)

conn = sqlite3.connect('data/openlms.db')
cursor = conn.cursor()
cursor.execute('UPDATE users SET password_hash = ? WHERE username = "admin"', (new_hash,))
conn.commit()
print('Rows updated:', cursor.rowcount)

# Verify
cursor.execute('SELECT username, password_hash FROM users WHERE username = "admin"')
for row in cursor.fetchall():
    print('Updated:', row)