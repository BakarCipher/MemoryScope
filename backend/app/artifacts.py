"""Conservative, transparent enrichment of engine output."""
import ipaddress
def flatten(rows):
    return [item for row in rows for item in [row,*flatten(row.get('__children',[]))]]
def enrich(plugin,result):
    findings=[]
    for index,row in enumerate(flatten(result.get('rows',[]))):
        if plugin=='network':
            for key in ('LocalAddr','ForeignAddr','RemoteAddr'):
                value=row.get(key)
                if value:
                    try:
                        address=ipaddress.ip_address(value)
                        row[key+'Classification']='public' if address.is_global else 'non-global/private/reserved'
                    except ValueError: row[key+'Classification']='unknown'
            row['ArtifactContext']='Historical memory artifact; not a live connection'
        if plugin=='malfind':
            findings.append({'severity':'warning','confidence':'medium','source_row':index,'reason':'Volatility malfind identified a suspicious memory region. Legitimate JIT or other software can produce similar regions; review permissions, bytes, and process context.','verdict':'indicator requiring investigation'})
        if plugin=='yara':
            findings.append({'severity':'information','confidence':'signature match','source_row':index,'reason':'YARA rule matched: '+row.get('rule','unknown')+'. A match alone is not a malware verdict.','verdict':'signature indicator'})
    result['findings']=findings
    return result
def compare_processes(listed,scanned):
    live={(r.get('PID'),r.get('Offset(V)',r.get('Offset'))) for r in flatten(listed)}
    return [{'artifact':r,'reason':'Scanning recovered a PID absent from the active list. This can indicate terminated processes, acquisition effects, or concealment.','severity':'information','verdict':'requires investigation'} for r in flatten(scanned) if not any(pid==r.get('PID') for pid,_ in live)]
