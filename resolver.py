import sys
import struct
import socket
import random
import time
import threading
from parser import Parser

NS = 2
A = 1
CNAME = 5 
PTR = 12 
MX = 15
IN = 1
SUPPORTED_TYPES = {A, NS, CNAME, PTR, MX}

class RootHint():

    def __init__(self, file_name):
        self.default_ttl = 0
        self.ns_records = {}
        self.a_records = {}

        with open(file_name, 'r') as f:
            for line in f:

                # Get rid of leading or trailing white spaces
                line = line.strip()

                # Ignore comments and blank line
                if line.startswith(';') or not line:
                    continue
                
                # Get rid of trailing comments
                line = line.split(';', 1)[0].strip()
                
                # Get rid of blank lines if they end up after splitting
                if not line:
                    continue

                parts = line.split()

                # Record default ttl
                if parts[0] == "$TTL":
                    self.default_ttl = int(parts[1])
                    continue

                new_record = {}

                index = 0

                # Record name
                new_record["owner"] = parts[index] if parts[index] == "." else parts[index].rstrip(".")
                index += 1

                if index < len(parts) and parts[index].isdigit():
                    new_record["ttl"] = int(parts[index])
                    index += 1
                elif index + 1 < len(parts) and parts[index + 1].isdigit():
                    # Current token is probably IN, TTL comes next
                    new_record["ttl"] = int(parts[index + 1])
                    index += 2
                else:
                    new_record["ttl"] = self.default_ttl

                # Default class
                new_record["class"] = IN

                # Record class if present
                if index < len(parts) and parts[index] == "IN":
                    index += 1

                # Record type
                new_record["type"] = self.get_type_code(parts[index])
                index += 1

                # Record data
                new_record["data"] = parts[index].rstrip(".")

                
                if (new_record["type"] == NS):
                    if (new_record["owner"].lower() in self.ns_records):
                        self.ns_records[new_record["owner"].lower()].append(new_record)
                    else:
                        self.ns_records[new_record["owner"].lower()] = [new_record]
                elif (new_record["type"] == A):
                    if (new_record["owner"].lower() in self.a_records):
                        self.a_records[new_record["owner"].lower()].append(new_record)
                    else:
                        self.a_records[new_record["owner"].lower()] = [new_record]

    def get_type_code(self, type_name):
            types = {'A': 1, 'NS': 2, 'CNAME': 5, 'PTR': 12, 'MX': 15}
            return types.get(type_name, 0)


class Resolver():

    def __init__(self, file, timeout):
       
       # Set up RootHint to answer questions
       self.root_hint = RootHint(file)
       self.timeout = timeout
       self.cache = {}
       self.cache_lock = threading.Lock()

    # Handle query and answer questions
    def handle_query(self, query):
        # Parse the query
        parser = Parser(query)

        total_questions = []
        total_answers = []
        total_additionals = []
        total_rcode = 0
        rcode = 0
        authoritative = 0

        # Iterate through questions and find answer from root hint file
        for q in parser.questions:

            if q.qtype not in SUPPORTED_TYPES:
                total_questions.append(q)
                total_answers.append([])
                total_additionals.append([])
                total_rcode += 2  # SERVFAIL
                continue

            answers = []
            additional = []
            found_sol = False

            # Data normalization
            qname = q.qname.lower()
            if (qname != "."):
                qname = qname.rstrip(".")

            cache = self._cache_get(qname, q.qtype, q.qclass)

            if (cache):
                total_questions.append(q)
                total_answers.append(cache)
                total_additionals.append([])
                total_rcode += 0
                continue
            elif (q.qtype == NS):
                if (qname in self.root_hint.ns_records):
                    answers = self.root_hint.ns_records[qname]
                    found_sol = True
                    for ns in answers:
                        ns_name = ns['data']
                        if (ns_name.lower() in self.root_hint.a_records):
                            glue = self.root_hint.a_records[ns_name.lower()]
                            additional.extend(glue)
            elif (q.qtype == A):
                if (qname in self.root_hint.a_records):
                    answers = self.root_hint.a_records[qname]
                    found_sol = True


            if (not found_sol):
                deadline = time.monotonic() + min(30, 50 * self.timeout)
                answers, additional, rcode, _, _, _, authoritative = self.__iterative_resolve(qname, q.qtype, q.qclass, depth=1, deadline=deadline)
                if (rcode == 0 and len(answers) != 0):
                    min_ttl = min(ans['ttl'] for ans in answers)
                    self._cache_put(qname, q.qtype, q.qclass, min_ttl, answers)

            total_questions.append(q)
            total_answers.append(answers)
            total_additionals.append(additional)
            total_rcode += rcode

        # build response for the query
        return self.build_response(parser.header, total_questions, total_answers, total_additionals, total_rcode, authoritative)

    # Get IP addresses of root files
    def _get_root_nameservers(self):
        # Return list of root server IPs from RootHint.
        ns_records = self.root_hint.ns_records.get('.', [])
        root_ips = []
        for ns in ns_records:
            ns_name = ns['data'].rstrip('.').lower()
            if ns_name in self.root_hint.a_records:
                for a in self.root_hint.a_records[ns_name]:
                    root_ips.append(a['data'])
        return root_ips
    
    def build_response(self, query_header, questions, answers, additionals, rcode, aa=0):
        response = self._build_response_inner(query_header, questions, answers, additionals, rcode, aa=aa)
        if len(response) > 512:
            empty_answers = [[] for _ in questions]
            empty_additionals = [[] for _ in questions]
            return self._build_response_inner(query_header, questions, empty_answers, empty_additionals, 2, 1, aa=aa)
        return response

    # Build a DNS response.
    def _build_response_inner(self, query_header, questions, answers, additionals, rcode, tc=0, aa=0):

        # Build header
        flags = 1 # QR = 1
        flags = (flags << 4) | query_header.opcode # OPCODE (copy from query)
        flags = (flags << 1) | aa
        flags = (flags << 1) | tc  # TC = 0 (already 0)
        flags = (flags << 1) | query_header.rd # Copy RD
        flags = (flags << 1) | 1 # RA = 1
        flags = (flags << 3) # Z, AD, CD = 0
        flags = (flags << 4) | rcode
        
        
        # Counts
        qdcount = len(questions)
        ancount = sum(len(x) for x in answers)
        arcount = sum(len(x) for x in additionals)
        nscount = 0
        
        header = struct.pack('!HHHHHH', query_header.id, flags, qdcount, ancount, nscount, arcount)
        
        # Build question section
        question_bytes = self.encode_questions(questions)
        
        # Build answer section
        answer_bytes = self.encode_records(answers)

        # Build authority section
        authority_bytes = b''   
        
        # Build additional section
        additional_bytes = self.encode_records(additionals)
        
        return header + question_bytes + answer_bytes + authority_bytes + additional_bytes

    def encode_questions(self, questions):
        questions_bytes = b''
        for q in questions:
            questions_bytes += self.encode_question(q.qname, q.qtype, q.qclass)
        return questions_bytes

    def encode_question(self, qname, qtype, qclass):
            qname_bytes = self.encode_name(qname)
            qtype_bytes = struct.pack('!H', qtype)
            qclass_bytes = struct.pack('!H', qclass)
            return qname_bytes + qtype_bytes + qclass_bytes

    def encode_name(self, name):
        if name.endswith('.'):
            name = name[:-1]
        parts = name.split('.')
        result = b''
        for part in parts:
            if part:
                result += bytes([len(part)])
                result += part.encode('ascii')
        result += b'\x00'
        return result

    def encode_records(self, records):
        result = b''
        for grp in records:
            for rec in grp:
                result += self.encode_name(rec['owner'])
                result += struct.pack('!H', rec['type'])
                result += struct.pack('!H', rec['class'])
                result += struct.pack('!I', rec['ttl'])
                rdata = self.encode_rdata(rec)
                result += struct.pack('!H', len(rdata))
                result += rdata
        return result

    def encode_rdata(self, record):
        if record['type'] in (NS, CNAME, PTR):
            return self.encode_name(record['data'])
        elif record['type'] == A:
            parts = record['data'].split('.')
            return bytes([int(p) for p in parts])
        elif record['type'] == MX:
            # parser.py currently stores MX data as "preference name" in one string,
            # e.g. "10 mail.example.com" — split it back apart
            parts = record['data'].split(' ', 1)
            if len(parts) != 2:
                return b''  # Malformed MX record
            pref_str, name = parts
            return struct.pack('!H', int(pref_str)) + self.encode_name(name)
        else:
            return b''

    def __iterative_resolve(self, qname, qtype, qclass, attempts=0, depth=0, cname_count=0, deadline=None):

        if depth > 10 or attempts > 50 or (deadline is not None and time.monotonic() > deadline):
            return [], [], 2, attempts, depth, cname_count, 0
        if cname_count > 10:
            return [], [], 2, attempts, depth, cname_count, 0

        # Get root server IPs
        root_ips = self._get_root_nameservers()
        
        # Try each root server
        for ns_ip in root_ips:
            answers, additional, rcode, attempts, depth, cname_count, aa = self.__resolve_step(ns_ip, qname, qtype, qclass, attempts, depth, cname_count, deadline)
            if rcode in (0, 3):
                return answers, additional, rcode, attempts, depth, cname_count, aa
        
        # All root servers failed
        return [], [], 2, attempts, depth, cname_count, 0

    def __resolve_step(self, ns_ip, qname, qtype, qclass, attempts=0, depth=0, cname_count=0, deadline=None):

        if depth > 10 or attempts > 50 or (deadline is not None and time.monotonic() > deadline):
            return [], [], 2, attempts, depth, cname_count, 0

        # CNAME Hop check
        if cname_count > 10:
            return [], [], 2, attempts, depth, cname_count, 0

        # Step 1: Send query
        parser = self._send_query(ns_ip, qname, qtype, qclass)

        # SERVERFAIL
        if not parser or parser.header.rcode == 2:
            return [], [], 2, attempts, depth, cname_count, 0

        # NXDOMAIN
        if parser.header.rcode == 3:
            return self._rr_list_to_dicts(parser.answers), [], 3, attempts, depth, cname_count, parser.header.aa
        # Check for all the CNAME in answers
        cnames = [rr for rr in parser.answers if rr.type == 5]

        if parser.header.rcode != 0:
            return [], [], 2, attempts, depth, cname_count, 0
            
        if parser.answers:

            # Check if we got the answer we wanted or a CNAME to chase

            # Check if we got the answer we wanted or a CNAME
            if cnames and qtype != 5:
                # Need to chase CNAMEs
                
                # Check if cname has a target
                final = [rr for rr in parser.answers if rr.type == qtype]
                if final:
                    chain = [rr for rr in parser.answers if rr.type in (5, qtype)]
                    return self._rr_list_to_dicts(chain), self._rr_list_to_dicts(parser.additional), 0, attempts, depth, cname_count, parser.header.aa

                # If no additional section or no IP to map to, we search for thier CNAMEs IP
                cname_count += 1
                answers, additional, rcode, attempts, depth, cname_count, aa = self.__iterative_resolve(cnames[-1].data, qtype, qclass, attempts + 1, depth, cname_count, deadline)
                if rcode in (0, 3):
                    answers = self._rr_list_to_dicts(cnames) + answers 
                    return answers, additional, rcode, attempts, depth, cname_count, aa
            else:
                return self._rr_list_to_dicts(parser.answers), self._rr_list_to_dicts(parser.additional), 0, attempts, depth, cname_count, parser.header.aa
        elif not parser.header.aa and parser.authority:
            # No answer, but NS to chase
            nameservers = [rr 
                           for rr in parser.authority 
                           if rr.type == 2 and
                           (qname == rr.name.rstrip(".").lower() or
                           qname.endswith("." + rr.name.rstrip(".").lower()))
                        ]
            ips = []
            no_ips = []
            for nameserver in nameservers:
                no_glue = True
                for rr in parser.additional:
                    if rr.type == 1 and nameserver.data.rstrip('.').lower() == rr.name.rstrip('.').lower():
                        ips.append(rr.data)
                        no_glue = False
                        break
                if no_glue:
                    no_ips.append(nameserver)
                
            for ip in ips:
                answers, additional, rcode, attempts, depth, cname_count, aa = self.__resolve_step(ip, qname, qtype, qclass, attempts + 1, depth + 1, cname_count, deadline)
                if rcode in (0, 3):
                    return answers, additional, rcode, attempts, depth, cname_count, aa

            for nameserver in no_ips:
                answers, additional, rcode, attempts, depth, cname_count, aa = self.__iterative_resolve(nameserver.data, 1, 1, attempts + 1, depth + 1, cname_count, deadline)
                if (rcode == 0 and len(answers) != 0):
                    ips = [rr['data'] for rr in answers if rr['type'] == 1]
                    for ip in ips:
                        answers, additional, rcode, attempts, depth, cname_count, aa = self.__resolve_step(ip, qname, qtype, qclass, attempts + 1, depth + 1, cname_count, deadline)
                        if rcode in (0, 3):
                            return answers, additional, rcode, attempts, depth, cname_count, aa

        if not parser.answers and parser.header.rcode == 0 and parser.header.aa == 1:
            return self._rr_list_to_dicts(parser.answers), [], 0, attempts, depth, cname_count, parser.header.aa

        return [], [], 2, attempts, depth, cname_count, 0

    def _send_query(self, ns_ip, qname, qtype, qclass, query_id=None):
        # Send a DNS query to a nameserver and return the parsed response.
        # Returns Parser object on success, None on timeout/error.
        if query_id is None:
            query_id = random.randint(0, 65535)

        # Build query message (QR=0, RD=0, QDCOUNT=1)
        flags = 0  # QR=0, OPCODE=0, AA=0, TC=0, RD=0, RA=0, RCODE=0
        header = struct.pack('!HHHHHH', query_id, flags, 1, 0, 0, 0)
        question_bytes = self.encode_question(qname, qtype, qclass)
        query = header + question_bytes

        # Create UDP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)

        try:
            sock.sendto(query, (ns_ip, 53))

            data, (src_ip, src_port) = sock.recvfrom(4096)

            # source IP check
            if src_ip != ns_ip or src_port != 53:                      
                return None

            # Parse the response
            parser = Parser(data)

            if parser.header.id != query_id: return None
            if parser.header.qr != 1: return None
            if parser.header.opcode != 0: return None
            if parser.header.tc != 0: return None
            if len(parser.questions) != 1: return None

            q = parser.questions[0]
            if q.qname.rstrip('.').lower() != qname.rstrip('.').lower(): return None
            if q.qtype != qtype or q.qclass != qclass: return None

            return parser
        
        except Exception as e:
            return None
        finally:
            sock.close()

    def _rr_to_dict(self, rr):
        # Convert a ResourceRecord object to a dict.
        return {
            'owner': rr.name,
            'ttl': rr.ttl,
            'class': rr.class_,
            'type': rr.type,
            'data': rr.data
        }

    def _rr_list_to_dicts(self, rr_list):
        # Convert a list of ResourceRecord objects to a list of dicts
        return [self._rr_to_dict(rr) for rr in rr_list if rr.type in SUPPORTED_TYPES]
    
    # Get record if in cache
    def _cache_get(self, qname, qtype, qclass):
        qname = qname.rstrip(".") if qname != "." else qname
        key = (qname.lower(), qtype, qclass)
        with self.cache_lock:
            if key in self.cache:
                records, exp = self.cache[key]
                remaining = int(exp - time.time())
                if remaining > 0:
                    return [dict(r, ttl=remaining) for r in records]
                else:
                    del self.cache[key] 
        return None

    # Append a record in cache
    def _cache_put(self, qname, qtype, qclass, ttl, records):
        # Normalize name
        qname = qname.rstrip(".").lower() if qname != "." else qname.lower()
        key = (qname, qtype, qclass)
        exp = time.time() + ttl
        with self.cache_lock:
            self.cache[key] = (records, exp)
    
    @staticmethod
    def handle_client(resolver, sock, data, client_addr):
        try:
            response = resolver.handle_query(data)
            sock.sendto(response, client_addr)
        except Exception as e:
            print(f"Thread error: {e}")



def main():

    if len(sys.argv) != 4:
        print("Usage: python3 resolver.py <root_hints_file> <timeout> <listen_port>")
        sys.exit(1)

    filename = sys.argv[1]
    timeout = int(sys.argv[2])
    listen_port = int(sys.argv[3])

    try:
        resolver = Resolver(filename, timeout)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.1', listen_port))
        print(f"Listing on port: {listen_port}")
        while True:
            try:
                data, client_addr = sock.recvfrom(4096)
                thread = threading.Thread(
                    target=Resolver.handle_client,
                    args=(resolver, sock, data, client_addr)
                )
                thread.start()
            except KeyboardInterrupt:
                break
            except Exception as e:
                print(f"Error: {e}")
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading file: {e}")
        sys.exit(1)
    finally:
        sock.close()

if __name__ == "__main__":
    main()