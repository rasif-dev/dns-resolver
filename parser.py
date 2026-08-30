import sys
import struct
import textwrap

MAX_LENGTH = 63

class Header():

    # Reads the header and return the current offset
    def __init__(self, data):

        self.header_size = 12

        # Check whether the data is of correct length
        if (len(data) < 12):
            raise ValueError("Header data lenght must be exactly 12 bytes!!!")

        self.data = data[0:12]

        # Unpack the components of Header
        self.id, flags, self.qdcount, self.ancount, self.nscount, self.arcount = struct.unpack('!HHHHHH', data[0:12])

        # Parse flags (16 bits)
        # Flags format: QR OPCODE AA TC RD RA Z AD CD RCODE
        self.qr = (flags >> 15) & 0x1      # Query/Response (1 bit)
        self.opcode = (flags >> 11) & 0xF  # Operation code (4 bits)
        self.aa = (flags >> 10) & 0x1      # Authoritative Answer (1 bit)
        self.tc = (flags >> 9) & 0x1       # Truncation (1 bit)
        self.rd = (flags >> 8) & 0x1       # Recursion Desired (1 bit)
        self.ra = (flags >> 7) & 0x1       # Recursion Available (1 bit)
        self.z = (flags >> 6) & 0x1        # Reserved (1 bit)
        self.ad = (flags >> 5) & 0x1       # Authenticated Data (1 bit)
        self.cd = (flags >> 4) & 0x1       # Checking Disabled (1 bit)
        self.rcode = flags & 0xF           # Response Code (4 bits)

        # Store raw flags for reference
        self.flags = flags

    # Get the RCODE name
    def get_rcode(self):
        names = {
            0: 'NOERROR',
            1: 'FORMERR', 
            2: 'SERVFAIL',
            3: 'NXDOMAIN',
            4: 'NOTIMP',
            5: 'REFUSED'
        }
        return names.get(self.rcode, f'Unknown({self.rcode})')

    # get OPCODE 
    def get_opcode(self):
        names = {
            0: 'QUERY',
            1: 'IQUERY',
            2: 'STATUS'
        }
        return names.get(self.opcode, f'Unknown({self.opcode})')

    def display(self):
        return textwrap.dedent(f"""
            ID: {self.id}
            --- FLAGS ---
            QR: {bool(self.qr)}
            Opcode: {self.get_opcode()}
            AA: {bool(self.aa)}
            TC: {bool(self.tc)}
            RD: {bool(self.rd)}
            RA: {bool(self.ra)}
            RCODE: {self.get_rcode()}
            --- COUNTS ---
            Questions: {self.qdcount}
            Answers: {self.ancount}
            Authority: {self.nscount}
            Additional: {self.arcount}
        """)

    

class Question():

    def __init__(self):
        self.qname = ''
        self.qtype = 0
        self.qclass = 0
        self.start = 0
        self.end = 0 # Last byte of his question on offset

    def read_question(self, current_pos, data):
        self.start = current_pos
        self.qname, current_pos = Parser.parse_name(current_pos, data)
        # Read QTYPE (2 bytes, big-endian)
        
        if current_pos + 2 > len(data):
            raise ValueError("Malformed Data")
        
        self.qtype = (data[current_pos] << 8) | data[current_pos + 1]
        current_pos += 2

        if current_pos + 2 > len(data):
            raise ValueError("Malformed Data")
        
        # Read QCLASS (2 bytes, big-endian)
        self.qclass = (data[current_pos] << 8) | data[current_pos + 1]
        current_pos += 2
        self.end = current_pos

        if current_pos > len(data):
            raise ValueError("Malformed Data")
        
        return current_pos

    @staticmethod
    def get_type_name(qtype):
    # Convert QTYPE number to name.
        names = {
            1: 'A',
            2: 'NS',
            5: 'CNAME',
            12: 'PTR',
            15: 'MX',
            6: 'SOA'
        }
        return names.get(qtype, f'Unknown({qtype})')

    @staticmethod
    def get_class_name(qclass):
    # Convert QCLASS number to name.
        names = {
            1: 'IN',
            255: 'Any'
        }
        return names.get(qclass, f'Unknown({qclass})')

    def display(self):
        # Get type and class names
        type_name = self.get_type_name(self.qtype)
        class_name = self.get_class_name(self.qclass)
        
        # Format the output
        # Add trailing dot if not already present
        if not self.qname.endswith('.'):
            qname_display = self.qname + '.'
        else:
            qname_display = self.qname
        
        return f"{qname_display} {class_name} {type_name}"


class ResourceRecord():
    def __init__(self):
        self.start = 0
        self.name = ''
        self.type = 0
        self.class_ = 0
        self.ttl = 0
        self.rdlength = 0
        self.rdata = b''
        self.end = 0
        self.data = ''

    def read_record(self, current_pos, data):
        # Parse one resource record starting at offset.

        if current_pos >= len(data):
            raise ValueError("Malformed Data")

        self.start = current_pos

        # 1. Read NAME (compressed domain name)
        self.name, current_pos = Parser.parse_name(current_pos, data)

        if current_pos + 2 > len(data):
            raise ValueError("Malformed Data")

        # 2. Read TYPE (2 bytes, big-endian)
        self.type = (data[current_pos] << 8) | data[current_pos + 1]
        current_pos += 2

        if current_pos + 2 > len(data):
            raise ValueError("Malformed Data")

        # 3. Read CLASS (2 bytes, big-endian)
        self.class_ = (data[current_pos] << 8) | data[current_pos + 1]
        current_pos += 2

        if current_pos + 4 > len(data):
            raise ValueError("Malformed Data")

        # 4. Read TTL (4 bytes, big-endian)
        self.ttl = (data[current_pos] << 24) | (data[current_pos + 1] << 16) | (data[current_pos + 2] << 8) | data[current_pos + 3]
        current_pos += 4

        if current_pos + 2 > len(data):
            raise ValueError("Malformed Data")

        # 5. Read RDLENGTH (2 bytes, big-endian)
        self.rdlength = (data[current_pos] << 8) | data[current_pos + 1]
        current_pos += 2

        if current_pos >= len(data):
            raise ValueError("Malformed Data")

        # 6. Read RDATA (RDLENGTH bytes)
        self.data, self.end = self.__parse_rdata(current_pos, data)

        if self.end > len(data) or self.end != current_pos + self.rdlength:
            # Name-based RDATA didn't fit its RDLENGTH box — treat as malformed for display,
            # but still trust RDLENGTH for where the next record starts.
            self.data = ' '.join(f'{b:02x}' for b in data[current_pos: current_pos + self.rdlength]) if current_pos + self.rdlength <= len(data) else '(malformed)'
            self.end = current_pos + self.rdlength
        
        return self.end

    @staticmethod
    def get_type_name(type_code):
        """Convert TYPE number to name."""
        names = {
            1: 'A',
            2: 'NS',
            5: 'CNAME',
            6: 'SOA',
            12: 'PTR',
            15: 'MX'
        }
        return names.get(type_code, f'Unknown({type_code})')

    @staticmethod
    def get_class_name(class_code):
        """Convert CLASS number to name."""
        names = {
            1: 'IN',
            255: 'Any'
        }
        return names.get(class_code, f'Unknown({class_code})')

    def __parse_rdata(self, current_pos, data):
        # Parse RDATA based on record type.

        if self.type == 1:  # A
            # IPv4 address
            if self.rdlength != 4:
                raise ValueError("Invalid A record length")

            if current_pos + 4 > len(data):
                raise ValueError("Malformed Data")
            
            ans =  '.'.join(str(b) for b in data[current_pos: current_pos + 4])
            return ans, current_pos + 4
        
        elif self.type == 2:  # NS
            # Name server (compressed name)
            ans, end = Parser.parse_name(current_pos, data)
            return ans, end
        
        elif self.type == 5:  # CNAME
            # Canonical name (compressed name)
            ans, end = Parser.parse_name(current_pos, data)
            return ans, end
        
        elif self.type == 12:  # PTR
            # Pointer target (compressed name)
            ans, end = Parser.parse_name(current_pos, data)
            return ans, end
        
        elif self.type == 15:  # MX
            # Preference (2 bytes) + Mail exchanger (compressed name)
            if current_pos + 2 > len(data):
                raise ValueError("Malformed Data")
            
            preference = (data[current_pos] << 8) | data[current_pos + 1]
            ans, end = Parser.parse_name(current_pos + 2, data)
            ans = f"{preference} {ans}"
            return ans, end
        
        else:
            # Unknown type - show hex
            if current_pos + self.rdlength > len(data):
                raise ValueError("Malformed Data")
            ans =  ' '.join(f'{b:02x}' for b in data[current_pos: current_pos + self.rdlength])
            return ans, (current_pos + self.rdlength)


    def display(self):
        # Display the resource record in the required format.
        type_name = ResourceRecord.get_type_name(self.type)
        class_name = ResourceRecord.get_class_name(self.class_)
        
        # Format the name (add trailing dot)
        name_display = self.name if self.name.endswith('.') else self.name + '.'
        
        return f"{name_display} {self.ttl} {class_name} {type_name} {self.data}"


class Parser():
    def __init__(self, data):
        self.data = data

        # Store the header
        self.header = Header(self.data)

        # 2. Store all sections
        self.questions = []
        self.answers = []
        self.authority = []
        self.additional = []

        current_pos = 12

        # Store all the questions
        for _ in range (self.header.qdcount):
            question = Question()
            current_pos = question.read_question(current_pos, self.data)
            self.questions.append(question)

        # Parse Answers (ANCOUNT of them)
        for _ in range(self.header.ancount):
            record = ResourceRecord()
            current_pos = record.read_record(current_pos, self.data)
            self.answers.append(record)
        
        # Parse Authority (NSCOUNT of them)
        for _ in range(self.header.nscount):
            record = ResourceRecord()
            current_pos = record.read_record(current_pos, self.data)
            self.authority.append(record)
        
        # Parse Additional (ARCOUNT of them)
        for _ in range(self.header.arcount):
            record = ResourceRecord()
            current_pos = record.read_record(current_pos, self.data)
            self.additional.append(record)

    def display(self):
        # Display the entire DNS message.

        # Header
        print(self.header.display())
        
        # Questions
        print("--- QUESTIONS ---")
        for q in self.questions:
            print(q.display())
        
        # Answers
        print("\n--- ANSWERS ---")
        for rr in self.answers:
            print(rr.display())
        
        # Authority
        print("\n--- AUTHORITY ---")
        for rr in self.authority:
            print(rr.display())
        
        # Additional
        print("\n--- ADDITIONAL ---")
        for rr in self.additional:
            print(rr.display())


    @staticmethod
    def parse_name(offset, message, jump_count=0):
        labels = []
        current_pos = offset
        jump_pos = 0
        total_len = 0

        while (True):
            if current_pos >= len(message):
                raise ValueError("Malformed Data")
            if (message[current_pos] == 0x00):
                total_len += 1
                if total_len > 255:
                    raise ValueError("Name exceeds 255 bytes")
                name =  ".".join(labels)
                if (name == ""):
                    name = "."
                return name, current_pos + 1
            # check whether the byte is a pointer or not
            if ((message[current_pos] & 0xC0 ) == 0xC0):
                if jump_count >= 20:
                    raise ValueError("Too many pointer jumps (>20)")
                jump_count += 1
                jump_pos = Parser.__pointer_to_offset(current_pos, message)
                label, _ = Parser.parse_name(jump_pos, message, jump_count)
                current_pos += 2
                total_len += 2
                if total_len > 255:
                    raise ValueError("Name exceeds 255 bytes")
                if current_pos > len(message):
                    raise ValueError("Malformed Data")
                labels.append(label)
                return ".".join(labels), current_pos
            else:
                length = message[current_pos]
                if length > MAX_LENGTH:
                    raise ValueError("Max length exceeded")
                current_pos += 1
                if current_pos + length > len(message):
                    raise ValueError("Malformed Data")
                total_len += 1 + length
                if total_len > 255:
                    raise ValueError("Name exceeds 255 bytes")
                label = message[current_pos : current_pos + length]
                try:
                    label = label.decode("ascii")
                except UnicodeDecodeError:
                    raise ValueError("Malformed Data")
                labels.append(label)
                current_pos += length
                continue

    @staticmethod
    # gets the offset from the pointer
    def __pointer_to_offset(offset, message):
        if offset > len(message):
                raise ValueError("Malformed Data")
        first_byte = message[offset]
        if offset + 1 > len(message):
            raise ValueError("Malformed Data")
        second_byte = message[offset + 1]
        offset = ((first_byte & 0x3F) << 8) | second_byte
        if offset > len(message):
            raise ValueError("Malformed Data")
        return offset

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 parser.py <message_file>")
        sys.exit(1)

    with open(sys.argv[1], 'rb') as f:
        data = bytearray(f.read())

    parser = Parser(data)
    parser.display()


if __name__ == "__main__":
    main()




    



        

