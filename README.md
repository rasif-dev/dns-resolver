# 🔍 DNS Resolver & Protocol Parser

**A fully compliant iterative DNS resolver built from scratch over raw UDP sockets, strictly following RFC 1035.**

---

## 🛡️ Defensive Security Features

| Feature | Implementation |
| :--- | :--- |
| **Spoofing Mitigation** | Validates source IP/port and matches query IDs before accepting responses |
| **Infinite Loop Prevention** | Jump-count limiting (max 20) on DNS compression pointers |
| **TTL-Based Caching** | Thread-safe cache with automatic expiration |
| **Recursive Descent Limits** | Depth ≤ 10, CNAME hops ≤ 10, attempts ≤ 50 |
| **RFC Compliance** | AA and TC flags set correctly, proper header validation |
| **Graceful Failure** | Malformed packets, timeouts, and server failures return clean errors |

---

## 📦 Installation

```bash
git clone https://github.com/[YOUR_USERNAME]/dns-resolver.git
cd dns-resolver
python3 resolver.py named.root.txt 5 53000
```

---

## 🚀 Usage

### Start the resolver

```bash
python3 resolver.py named.root.txt 5 53000
# Listening on port: 53000
```

### Query the resolver

```bash
dig @127.0.0.1 -p 53000 unsw.edu.au A
```

### Example output

```
; <<>> DiG 9.10.6 <<>> @127.0.0.1 -p 53000 unsw.edu.au A
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345
;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;unsw.edu.au.           IN  A

;; ANSWER SECTION:
unsw.edu.au.     47     IN  A   18.67.93.81
unsw.edu.au.     47     IN  A   18.67.93.97
unsw.edu.au.     47     IN  A   18.67.93.67
unsw.edu.au.     47     IN  A   18.67.93.113
```

---

## 🧠 How It Works

1. **Root Hints:** Starts with the root server IPs from `named.root.txt`.
2. **Iterative Resolution:** Follows referrals from root → TLD → authoritative NS.
3. **CNAME Chasing:** Follows CNAME chains up to 10 hops.
4. **Caching:** Stores resolved records with TTL-based expiration.
5. **Spoofing Protection:** Validates source IP, port, and query ID on every response.

---

## 📂 Project Structure

```
dns-resolver/
├── resolver.py          # Main resolver logic
├── parser.py            # DNS wire format parser (RFC 1035)
├── named.root.txt       # Root hints file
├── requirements.txt     # No external dependencies
└── README.md            # This file
```

---

## 🛠️ Tech Stack

- **Python 3.10+**
- **Standard Library Only** (no external dependencies)
- **socket** (UDP networking)
- **struct** (binary parsing)
- **threading** (concurrent query handling)

---

## 👤 Author

**Raheel Asif**  
Computer Science @ UNSW Sydney (WAM: 76.4, Distinction)  
[LinkedIn](https://linkedin.com/in/[YOUR_LINKEDIN]) | [GitHub](https://github.com/[YOUR_USERNAME])

---

## 📄 License

Educational and portfolio use only.