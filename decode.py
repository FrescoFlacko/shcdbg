"""Decoders for SHC recipe events. Every address, guest register and record offset
comes from a release profile (profiles/*.json); without one, the 5.1r08 profile
is used so existing callers keep their behaviour."""
import struct

import profiles as _profiles


class _View:
    """Profile symbols and decoder parameters for one recipe."""

    def __init__(self, profile, phase, recipe):
        profile = profile or _profiles.reference()
        self.release = profile['release']
        self.symbols = {k: int(v['address'], 16) for k, v in profile['symbols'][phase].items()
                        if v.get('address')}
        self.params = profile['decoder'][recipe]

    def __getattr__(self, name):
        try:
            return self.__dict__['symbols'][name]
        except KeyError:
            pass
        try:
            return self.__dict__['params'][name]
        except KeyError:
            raise AttributeError(name) from None


_R16 = {'ax': 'eax', 'bx': 'ebx', 'cx': 'ecx', 'dx': 'edx', 'si': 'esi', 'di': 'edi', 'bp': 'ebp'}
_R8 = {'al': 'eax', 'bl': 'ebx', 'cl': 'ecx', 'dl': 'edx'}


def value(event, location):
    """A guest value named by a profile: x86 register (eax, bx, bl) or stack slot
    'esp+0xOFF:SIZE' read from the event's 128-byte stack capture."""
    regs = event['registers']
    if location in regs:
        return regs[location]
    if location in _R16:
        return regs[_R16[location]] & 0xffff
    if location in _R8:
        return regs[_R8[location]] & 0xff
    offset, size = _profiles.stack_location(location)
    stack = bytes.fromhex(event['stack']['hex'])
    return int.from_bytes(stack[offset:offset + size], 'little')


def _hits(events):
    return (e for e in events if e['event'] in ('break', 'instruction'))


def _node(event, view, current):
    dumps = event.get('dumps', [])
    if len(dumps) > view.node_dump:
        node = bytes.fromhex(dumps[view.node_dump]['hex'])
        if len(node) >= view.node_line_offset + 2:
            current['source_line'] = struct.unpack_from('<H', node, view.node_line_offset)[0]
            current['ir_opcode'] = node[0]
            current['node'] = dumps[view.node_dump]['address']


def allocator_calls(events, profile=None):
    """temporary_gpr_select calls: masks are R bit masks (bit n = Rn)."""
    v = _View(profile, 'SHCGEN', 'registers')
    calls = []
    current = None
    for event in _hits(events):
        va = event['va']
        regs = event['registers']
        if va == v.symbols.get('fr_entry'):
            current = None      # template writes after an FR selection are not this call's
            continue
        if va == v.alloc_entry:
            stack = bytes.fromhex(event['stack']['hex'])
            if len(stack) < 16:
                continue
            ret, excluded, preferred, order = struct.unpack_from('<4I', stack)
            current = {'call': len(calls) + 1, 'entry_sequence': event['sequence'],
                       'caller_return': ret, 'excluded': excluded & 0xffff,
                       'preferred': preferred & 0xffff, 'ascending': bool(order & 0xff),
                       'candidates': []}
            last = read_dump(event, v.last_register, 1)
            if last is not None:
                current['previous_register'] = last[0]
            calls.append(current)
        elif current is not None and va == v.alloc_score:
            current['candidates'].append({'register': value(event, v.score_register) & 0xffff,
                                          'class': value(event, v.score_class_register) & 0xffff})
        elif current is not None and va == v.alloc_select:
            current['selected'] = value(event, v.select_register) & 0xffff
        elif current is not None and va == v.alloc_write:
            current['write_sequence'] = event['sequence']
            current['written_register'] = value(event, v.write_register) & 0xff
            current['template_slot'] = (value(event, v.write_slot_base_register)
                                        + value(event, v.write_slot_index_register)) & 0xffffffff
            _node(event, v, current)
    return calls


def fpr_calls(events, profile=None):
    """temporary_fpr_select calls: masks are FR bit masks (bit n = FRn), ids 16..31."""
    v = _View(profile, 'SHCGEN', 'fp-registers')
    writes = {v.symbols[k] for k in v.symbols if k.startswith('fr_write')}
    calls = []
    current = None
    for event in _hits(events):
        va = event['va']
        regs = event['registers']
        if va == v.symbols.get('alloc_entry'):
            current = None
        elif va == v.fr_entry:
            stack = bytes.fromhex(event['stack']['hex'])
            if len(stack) < 12:
                continue
            ret, excluded, preferred = struct.unpack_from('<3I', stack)
            current = {'call': len(calls) + 1, 'entry_sequence': event['sequence'],
                       'caller_return': ret, 'excluded': excluded & 0xffff,
                       'preferred': preferred & 0xffff, 'candidates': []}
            last = read_dump(event, v.last_register, 1)
            if last is not None:
                current['previous_id'] = last[0]
            calls.append(current)
        elif current is not None and va == v.fr_score:
            current['candidates'].append({'id': value(event, v.score_register) & 0xffff,
                                          'class': value(event, v.score_class_register) & 0xffff})
        elif current is not None and va == v.fr_select:
            current['selected_id'] = value(event, v.select_register) & 0xffff
        elif current is not None and va in writes:
            current['write_sequence'] = event['sequence']
            current['written_register'] = value(event, v.write_register) & 0xff
            _node(event, v, current)
    return calls


def describe(calls, release='5.1r08'):
    lines = [f'SHC {release} allocator calls (class 2 beats class 3; first candidate wins ties):']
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


def describe_fpr(calls, base=16):
    lines = ['FR temporary selections (internal ids 16..31 = FR0..FR15):']
    for c in calls:
        sel = c.get('selected_id')
        ranks = ', '.join(f"FR{x['id'] - base}:{x['class']}" for x in c['candidates'])
        lines.append(f"call {c['call']:2d} caller={c['caller_return']:08x} exclude={c['excluded']:04x} "
                     f"prefer={c['preferred']:04x} -> {'FR%d' % (sel - base) if sel is not None else '?'}"
                     + (f"; source line {c['source_line']}" if 'source_line' in c else ''))
        lines.append('    ' + ranks)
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


def schedule_issues(events, profile=None):
    v = _View(profile, 'SHCASM', 'schedule')
    rows = []
    for e in _hits(events):
        if e['va'] not in (v.sched_issue_first, v.sched_issue_second):
            continue
        stack = bytes.fromhex(e['stack']['hex'])
        if len(stack) < max(v.second_index_stack, v.cycle_stack) + 4:
            continue
        second = e['va'] == v.sched_issue_second
        index = stack[v.second_index_stack] if second else value(e, v.first_index_register) & 0xff
        record = read_dump(e, v.sched_window + index * v.record_stride, v.record_stride)
        row = {'sequence': e['sequence'], 'issue': 2 if second else 1, 'index': index,
               'cycle': struct.unpack_from('<I', stack, v.cycle_stack)[0]}
        if record is not None:
            row.update(opcode=record[v.opcode_offset], latency=record[v.latency_offset],
                       issue_class=record[v.issue_class_offset],
                       priority=struct.unpack_from('<I', record, v.priority_offset)[0])
        rows.append(row)
    return rows


def pool_events(events, profile=None):
    v = _View(profile, 'SHCASM', 'pools')
    widths = {int(k): w for k, w in v.width_codes.items()}
    rows = []
    for e in _hits(events):
        if e['va'] not in (v.pool_flush, v.pool_constant):
            continue
        offset = read_dump(e, v.output_offset, 4)
        row = {'sequence': e['sequence'], 'kind': 'flush' if e['va'] == v.pool_flush else 'constant'}
        if offset is not None:
            row['offset'] = struct.unpack('<I', offset)[0]
        stack = bytes.fromhex(e['stack']['hex'])
        if row['kind'] == 'constant' and len(stack) >= 16:
            _, value, expression, width = struct.unpack_from('<4I', stack)
            row.update(value=value, expression=expression, width=widths.get(width))
        rows.append(row)
    return rows


def delay_acceptances(events, profile=None):
    """Acceptance stores. The new flags byte is either a guest register about to be
    stored (flags_register) or, for a read-modify-write OR store, before | flags_or."""
    v = _View(profile, 'SHCPEP', 'delay-slot')
    rows = []
    for e in _hits(events):
        if e['va'] != v.delay_accept:
            continue
        record = value(e, v.record_register)
        before = read_dump(e, record + v.flags_offset, 1)
        if 'flags_register' in v.params:
            after = value(e, v.flags_register) & 0xff
        else:
            after = (before[0] | v.flags_or) if before is not None else None
        rows.append({'sequence': e['sequence'], 'record': record,
                     'flags_before': (before or b'\x00')[0], 'flags_after': after})
    return rows


def colouring_groups(events, profile=None):
    """SHCMDL global colouring: one group per sort (function) with the sorted node
    priorities and every colour commit resolved through the colour->register table."""
    v = _View(profile, 'SHCMDL', 'colouring')

    def u32(e, address):
        raw = read_dump(e, address, 4)
        return struct.unpack('<I', raw)[0] if raw is not None else None

    def nodes(e):
        count = u32(e, v.colour_node_count)
        out = []
        for k in range(min(count or 0, v.max_nodes)):
            ptr = u32(e, v.colour_nodes + 4 * k)
            raw = read_dump(e, ptr, 12) if ptr is not None else None
            n = {'node': ptr}
            if raw is not None:
                n.update(kind=struct.unpack_from('<H', raw, v.node_kind_offset)[0],
                         weight=struct.unpack_from('<i', raw, v.node_weight_offset)[0],
                         priority=struct.unpack_from('<i', raw, v.node_priority_offset)[0])
            out.append(n)
        return count, out

    def register(e, fp, colour):
        table_ptr = u32(e, v.colour_table_fr if fp else v.colour_table_r)
        table = read_dump(e, table_ptr, 12) if table_ptr is not None else None
        if table is None or not 1 <= colour <= len(table):
            return None
        reg = table[colour - 1]
        return 'FR%d' % (reg - v.fr_base_id) if fp else 'R%d' % reg

    groups, group = [], None
    for e in _hits(events):
        va = e['va']
        if va == v.colour_sort_before:
            count, created = nodes(e)
            group = {'group': len(groups) + 1, 'sequence': e['sequence'], 'node_count': count,
                     'creation': [n['node'] for n in created], 'sorted': [], 'commits': []}
            groups.append(group)
        elif group is None:
            continue
        elif va == v.colour_sort_after:
            group['sorted'] = nodes(e)[1]
        elif va in (v.colour_commit_r, v.colour_commit_fr):
            fp = va == v.colour_commit_fr
            node = value(e, v.fr_commit_node_register if fp else v.r_commit_node_register)
            colour = value(e, v.fr_commit_colour_register if fp else v.r_commit_colour_register) & 0xffff
            group['commits'].append({'sequence': e['sequence'], 'node': node, 'bank': 'FR' if fp else 'R',
                                     'colour': colour, 'register': register(e, fp, colour)})
    return groups
