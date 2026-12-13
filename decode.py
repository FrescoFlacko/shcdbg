"""Release08 SHCGEN allocator observations; addresses are hash-pinned by recipes."""
import struct

ENTRY = 0x413f60
SCORE = 0x414061
SELECT = 0x41412a
WRITE = 0x40fad5
# FR counterpart (temporary_fpr_select, 0x414170-0x41431f): internal ids 16..31 = FR0..FR15.
FR_ENTRY = 0x414170
FR_SCORE = 0x414222      # after the rank classifier call: AX=rank, ESI=internal id
FR_SELECT = 0x4142e8     # winner commit path: BX=internal id
# The caller at 0x40f9e4/0x40fa0a writes BL to the same template slot as 0x40fad5,
# in the same frame (so the node dump [esp+0x68] is valid there too).
FR_WRITES = (0x40f9fd, 0x40fa23)


def allocator_calls(events):
    calls = []
    current = None
    for event in events:
        if event['event'] not in ('break', 'instruction'):
            continue
        va = event['va']
        regs = event['registers']
        if va == FR_ENTRY:
            current = None      # template writes after an FR selection are not this call's
            continue
        if va == ENTRY:
            stack = bytes.fromhex(event['stack']['hex'])
            if len(stack) < 16:
                continue
            ret, excluded, preferred, order = struct.unpack_from('<4I', stack)
            current = {'call': len(calls) + 1, 'entry_sequence': event['sequence'],
                       'caller_return': ret, 'excluded': excluded & 0xffff,
                       'preferred': preferred & 0xffff, 'ascending': bool(order & 0xff),
                       'candidates': []}
            dumps = event.get('dumps', [])
            if dumps and dumps[0]['address'] == 0x468178 and len(dumps[0]['hex']) >= 2:
                current['previous_register'] = int(dumps[0]['hex'][:2], 16)
            calls.append(current)
        elif current is not None and va == SCORE:
            current['candidates'].append({'register': regs['esi'] & 0xffff,
                                          'class': regs['eax'] & 0xffff})
        elif current is not None and va == SELECT:
            current['selected'] = regs['ebx'] & 0xffff
        elif current is not None and va == WRITE:
            current['write_sequence'] = event['sequence']
            current['written_register'] = regs['ebx'] & 0xff
            current['template_slot'] = (regs['eax'] + regs['ecx']) & 0xffffffff
            dumps = event.get('dumps', [])
            if len(dumps) > 2:
                node = bytes.fromhex(dumps[2]['hex'])
                if len(node) >= 12:
                    current['source_line'] = struct.unpack_from('<H', node, 10)[0]
                    current['ir_opcode'] = node[0]
                    current['node'] = dumps[2]['address']
    return calls


def fpr_calls(events):
    """temporary_fpr_select calls: masks are FR bit masks (bit n = FRn), ids 16..31."""
    calls = []
    current = None
    for event in events:
        if event['event'] not in ('break', 'instruction'):
            continue
        va = event['va']
        regs = event['registers']
        if va == ENTRY:
            current = None
        elif va == FR_ENTRY:
            stack = bytes.fromhex(event['stack']['hex'])
            if len(stack) < 12:
                continue
            ret, excluded, preferred = struct.unpack_from('<3I', stack)
            current = {'call': len(calls) + 1, 'entry_sequence': event['sequence'],
                       'caller_return': ret, 'excluded': excluded & 0xffff,
                       'preferred': preferred & 0xffff, 'candidates': []}
            last = read_dump(event, 0x468178, 1)
            if last is not None:
                current['previous_id'] = last[0]
            calls.append(current)
        elif current is not None and va == FR_SCORE:
            current['candidates'].append({'id': regs['esi'] & 0xffff, 'class': regs['eax'] & 0xffff})
        elif current is not None and va == FR_SELECT:
            current['selected_id'] = regs['ebx'] & 0xffff
        elif current is not None and va in FR_WRITES:
            current['write_sequence'] = event['sequence']
            current['written_register'] = regs['ebx'] & 0xff
            dumps = event.get('dumps', [])
            if len(dumps) > 2:
                node = bytes.fromhex(dumps[2]['hex'])
                if len(node) >= 12:
                    current['source_line'] = struct.unpack_from('<H', node, 10)[0]
                    current['ir_opcode'] = node[0]
    return calls


def describe(calls):
    lines = ['Release08 allocator calls (class 2 beats class 3; first candidate wins ties):']
    for c in calls:
        candidates = ', '.join(f"r{x['register']}:{x['class']}" for x in c['candidates'])
        line = (f"call {c['call']:2d} caller={c['caller_return']:08x} "
                f"exclude={c['excluded']:04x} prefer={c['preferred']:04x} "
                f"previous=r{c.get('previous_register', '?')} -> r{c.get('selected', '?')}")
        if 'source_line' in c:
            line += f"; source line {c['source_line']}, IR {c['ir_opcode']:02x}, template slot {c['template_slot']:08x}"
        lines.append(line)
        lines.append('    ' + candidates)
    return lines


def read_dump(event, address, size):
    """Read a bounded slice from possibly adjacent dump records."""
    found = bytearray()
    while len(found) < size:
        pos = address + len(found)
        for d in event.get('dumps', []):
            data = bytes.fromhex(d['hex'])
            offset = pos - d['address']
            if 0 <= offset < len(data):
                found += data[offset:offset + size - len(found)]
                break
        else:
            return None
    return bytes(found)


def schedule_issues(events):
    rows = []
    for e in events:
        if e['event'] not in ('break', 'instruction') or e['va'] not in (0x41dc89, 0x41de0d):
            continue
        stack = bytes.fromhex(e['stack']['hex'])
        if len(stack) < 0x20:
            continue
        second = e['va'] == 0x41de0d
        index = stack[0x1c] if second else e['registers']['ebp'] & 0xff
        record = read_dump(e, 0x445d80 + index * 0xe8, 0xe8)
        row = {'sequence': e['sequence'], 'issue': 2 if second else 1, 'index': index,
               'cycle': struct.unpack_from('<I', stack, 0x14)[0]}
        if record is not None:
            row.update(opcode=record[0], latency=record[0x54], issue_class=record[0x55],
                       priority=struct.unpack_from('<I', record, 0x5c)[0])
        rows.append(row)
    return rows


def pool_events(events):
    rows = []
    for e in events:
        if e['event'] not in ('break', 'instruction') or e['va'] not in (0x409870, 0x409b40):
            continue
        offset = read_dump(e, 0x442de0, 4)
        row = {'sequence': e['sequence'], 'kind': 'flush' if e['va'] == 0x409870 else 'constant'}
        if offset is not None:
            row['offset'] = struct.unpack('<I', offset)[0]
        stack = bytes.fromhex(e['stack']['hex'])
        if row['kind'] == 'constant' and len(stack) >= 16:
            _, value, expression, width = struct.unpack_from('<4I', stack)
            row.update(value=value, expression=expression, width={1: 2, 2: 4}.get(width))
        rows.append(row)
    return rows


def delay_acceptances(events):
    return [{'sequence': e['sequence'], 'record': e['registers']['esi'],
             'flags_before': (read_dump(e, e['registers']['esi'] + 1, 1) or b'\x00')[0],
             'flags_after': e['registers']['eax'] & 0xff}
            for e in events if e['event'] in ('break', 'instruction') and e['va'] == 0x4104c0]
