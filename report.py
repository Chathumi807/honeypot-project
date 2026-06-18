import sqlite3

DB_FILE = "honeypot_memory.db"

def print_header(title):
    print("\n" + "=" * 50)
    print(title)
    print("=" * 50)

def total_attempts(conn):
    cur = conn.execute("SELECT COUNT(*) FROM attempts")
    count = cur.fetchone()[0]
    print_header("TOTAL ATTACK ATTEMPTS")
    print(f"Total logged attempts: {count}")

def attempts_per_service(conn):
    print_header("ATTEMPTS PER SERVICE")
    cur = conn.execute("""
        SELECT service, COUNT(*) as cnt
        FROM attempts
        GROUP BY service
        ORDER BY cnt DESC
    """)
    for row in cur.fetchall():
        print(f"{row[0]:<12} -> {row[1]} attempts")

def top_attacker_ips(conn, limit=5):
    print_header(f"TOP {limit} ATTACKER IPs")
    cur = conn.execute("""
        SELECT src_ip, COUNT(*) as cnt
        FROM attempts
        GROUP BY src_ip
        ORDER BY cnt DESC
        LIMIT ?
    """, (limit,))
    for row in cur.fetchall():
        print(f"{row[0]:<15} -> {row[1]} attempts")

def top_usernames(conn, limit=5):
    print_header(f"TOP {limit} USERNAMES TRIED")
    cur = conn.execute("""
        SELECT username, COUNT(*) as cnt
        FROM attempts
        GROUP BY username
        ORDER BY cnt DESC
        LIMIT ?
    """, (limit,))
    for row in cur.fetchall():
        print(f"{row[0]:<15} -> {row[1]} times")

def top_passwords(conn, limit=5):
    print_header(f"TOP {limit} PASSWORDS TRIED")
    cur = conn.execute("""
        SELECT password, COUNT(*) as cnt
        FROM attempts
        GROUP BY password
        ORDER BY cnt DESC
        LIMIT ?
    """, (limit,))
    for row in cur.fetchall():
        print(f"{row[0]:<15} -> {row[1]} times")

def recent_attempts(conn, limit=5):
    print_header(f"MOST RECENT {limit} ATTEMPTS")
    cur = conn.execute("""
        SELECT timestamp, src_ip, service, username, password
        FROM attempts
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    for row in cur.fetchall():
        print(f"{row[0]} | {row[1]:<15} | {row[2]:<10} | user={row[3]} pass={row[4]}")

def generate_report():
    conn = sqlite3.connect(DB_FILE)
    total_attempts(conn)
    attempts_per_service(conn)
    top_attacker_ips(conn)
    top_usernames(conn)
    top_passwords(conn)
    recent_attempts(conn)
    conn.close()
    print("\n" + "=" * 50)
    print("END OF REPORT")
    print("=" * 50)

if __name__ == "__main__":
    generate_report()
