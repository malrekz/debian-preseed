## Shared, non-executing firewall policy grammar. Both the unprivileged
## picker and privileged transaction owner independently use this module.
import std/[strutils, sets]
from std/unicode import validateUtf8

const
  firewallStatePath* = "__INSTALLER_PATH_DIR_ETC__/nftables/firewall-security.rules"
  maxRules* = 128
  maxStateBytes* = 65536
  lan4 = "{ 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }"
  lan6 = "{ fc00::/7, fe80::/10 }"

type FirewallRule* = object
  id*, direction*, verdict*, protocol*, scope*, cidr*: string
  port*: int

{.emit: """
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
static int fw_address(const char *text, unsigned char *out) {
    if (inet_pton(AF_INET,text,out)==1) return 4;
    if (inet_pton(AF_INET6,text,out)==1) return 16;
    return 0;
}
static int fw_read_policy(const char *path,int mode,char *out,size_t cap) {
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0) return -1;
    struct stat s,after,current;
    size_t used=0;
    int result=-1;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=0||s.st_gid!=0||
       s.st_nlink!=1||(s.st_mode&022)||(mode>=0&&(s.st_mode&07777)!=(mode_t)mode)||
       s.st_size<0||(uint64_t)s.st_size>=cap) goto done;
    while(used<cap) {
        ssize_t n=read(fd,out+used,cap-used);
        if(n<0&&errno==EINTR) continue;
        if(n<0) goto done;
        if(!n) break;
        used+=(size_t)n;
    }
    if(used!=(size_t)s.st_size||fstat(fd,&after)||lstat(path,&current)||
       s.st_dev!=after.st_dev||s.st_ino!=after.st_ino||s.st_size!=after.st_size||
       s.st_mtim.tv_sec!=after.st_mtim.tv_sec||s.st_mtim.tv_nsec!=after.st_mtim.tv_nsec||
       s.st_ctim.tv_sec!=after.st_ctim.tv_sec||s.st_ctim.tv_nsec!=after.st_ctim.tv_nsec||
       after.st_dev!=current.st_dev||after.st_ino!=current.st_ino||
       after.st_ctim.tv_sec!=current.st_ctim.tv_sec||after.st_ctim.tv_nsec!=current.st_ctim.tv_nsec) goto done;
    result=(int)used;
done:
    close(fd);
    return result;
}
""".}
proc parseAddress(raw:cstring; bytes:ptr uint8):cint {.importc:"fw_address",nodecl.}
proc readRaw(path:cstring; mode:cint; data:pointer; cap:csize_t):cint {.importc:"fw_read_policy",nodecl.}

proc invalid() {.noreturn.} = raise newException(ValueError,"invalid managed firewall policy")

proc decimal*(value:string; maximum:int):int =
  if value.len notin 1..64:invalid()
  for c in value:
    if c notin {'0'..'9'}:invalid()
    let digit=ord(c)-ord('0')
    if digit>maximum or result>(maximum-digit) div 10:invalid()
    result=result*10+digit

proc validateId*(id:string) =
  if id.len!=9 or not id.startsWith("rule-") or not id[5..^1].allCharsInSet({'0'..'9'}):invalid()

proc dottedPrefix(value:string):int =
  var bytes:array[16,uint8]
  if parseAddress(value.cstring,addr bytes[0])!=4:invalid()
  # IPv4 dotted netmask or hostmask, preserving Python ipaddress semantics.
  for invert in false..true:
    var count=0
    var zero=false
    var valid=true
    for i in 0..<4:
      let b=if invert: bytes[i] xor 255'u8 else: bytes[i]
      for bit in countdown(7,0):
        if (b and (1'u8 shl bit))!=0:
          if zero:valid=false
          inc count
        else:zero=true
    if valid:return count
  invalid()

proc canonicalV6(bytes:array[16,uint8]):string =
  var groups:array[8,int]
  for i in 0..<8:groups[i]=int(bytes[i*2])*256+int(bytes[i*2+1])
  var bestStart = -1
  var bestLen=1
  var i=0
  while i<8:
    if groups[i]!=0:
      inc i
      continue
    let start=i
    while i<8 and groups[i]==0:inc i
    if i-start>bestLen:
      bestStart=start
      bestLen=i-start
  i=0
  while i<8:
    if i==bestStart:
      result.add("::")
      i+=bestLen
    else:
      if result.len>0 and result[^1]!=':':result.add(':')
      var field=toHex(groups[i],4).toLowerAscii()
      var offset=0
      while offset<3 and field[offset]=='0':inc offset
      result.add(field[offset..^1])
      inc i

proc normalizeCidr*(value:string):string =
  if value.len notin 1..64 or '\0' in value or '%' in value:invalid()
  let parts=value.split('/')
  if parts.len notin 1..2:invalid()
  var bytes:array[16,uint8]
  let size=int(parseAddress(parts[0].cstring,addr bytes[0]))
  if size != 4 and size != 16:invalid()
  let bits=size*8
  let prefix=if parts.len==1:bits
             elif size==4 and '.' in parts[1]:dottedPrefix(parts[1])
             else:decimal(parts[1],bits)
  for bit in prefix..<bits:
    bytes[bit div 8]=bytes[bit div 8] and not (1'u8 shl (7-bit mod 8))
  if size==4:
    result= $bytes[0] & "." & $bytes[1] & "." & $bytes[2] & "." & $bytes[3]
  else:result=canonicalV6(bytes)
  result.add("/" & $prefix)

proc normalizeRule*(args:openArray[string]):FirewallRule =
  if args.len!=6 or args[0] notin ["incoming","outgoing"] or
      args[1] notin ["allow","block"] or args[2] notin ["tcp","udp"]:invalid()
  let port=decimal(args[3],65535)
  if port==0:invalid()
  result=FirewallRule(direction:args[0],verdict:args[1],protocol:args[2],port:port,scope:args[4])
  case result.scope
  of "any","lan":
    if args[5]!="-":invalid()
    result.cidr="-"
  of "ip":result.cidr=normalizeCidr(args[5])
  else:invalid()

proc fields*(rule:FirewallRule):seq[string] =
  @[rule.direction,rule.verdict,rule.protocol,$rule.port,rule.scope,rule.cidr]

proc parseRules*(data:string):seq[FirewallRule] =
  if data.len>maxStateBytes or validateUtf8(data) != -1 or '\0' in data:invalid()
  var identifiers=initHashSet[string]()
  for line in data.splitLines():
    if line.len==0 or line.strip(leading=true,trailing=false).startsWith("#"):continue
    let row=line.split('\t')
    if row.len!=7 or result.len>=maxRules:invalid()
    validateId(row[0])
    if row[0] in identifiers:invalid()
    identifiers.incl(row[0])
    var rule=normalizeRule(row[1..^1])
    rule.id=row[0]
    result.add(rule)

proc readPolicyFile*(path:string; mode:int; maximum:int):string =
  if maximum notin 1..16*1024*1024 or '\0' in path:invalid()
  result=newString(maximum+1)
  let n=readRaw(path.cstring,cint(mode),addr result[0],csize_t(result.len))
  if n<0:raise newException(IOError,"unsafe or unavailable managed firewall file")
  result.setLen(int(n))

proc loadManagedRules*():seq[FirewallRule] = parseRules(readPolicyFile(firewallStatePath,0o644,maxStateBytes))

proc nextRuleId*(rules:seq[FirewallRule]):string =
  var used=initHashSet[string]()
  for rule in rules:used.incl(rule.id)
  for i in 1..9999:
    let candidate="rule-" & align($i,4,'0')
    if candidate notin used:return candidate
  invalid()

proc description(rule:FirewallRule):string =
  result=rule.direction & " " & rule.verdict & " " & rule.protocol & " port " & $rule.port & " scope=" & rule.scope
  if rule.cidr!="-":result.add(" cidr=" & rule.cidr)

proc ruleLabel*(rule:FirewallRule):string = rule.id & "  " & description(rule)

proc statusText*(rules:seq[FirewallRule]):string =
  if rules.len==0:return "No managed firewall rules are configured.\n"
  for rule in rules:result.add(rule.id & ": " & description(rule) & "\n")

proc admitRules(rules:openArray[FirewallRule]) =
  # Validate the actual typed records, not an intermediate text that could
  # discard a record as a comment or normalize it to a different identity.
  if rules.len > maxRules: invalid()
  var identifiers = initHashSet[string](max(4, rules.len * 2))
  for rule in rules:
    validateId(rule.id)
    if rule.id in identifiers: invalid()
    identifiers.incl(rule.id)
    var canonical = normalizeRule(fields(rule))
    canonical.id = rule.id
    if canonical != rule: invalid()

proc serializeAdmitted(rules:openArray[FirewallRule]):string =
  result="# Managed by labwc-firewall-action-root.\n# id\tdirection\tverdict\tprotocol\tport\tscope\tcidr\n"
  for rule in rules:result.add(rule.id & "\t" & fields(rule).join("\t") & "\n")

proc renderAdmitted(rules:openArray[FirewallRule]):string =
  result="# Managed by labwc-firewall-action-root.\n# Persistent Computer Management firewall rules.\n"
  for rule in rules:
    let chain=if rule.direction=="incoming":"local_input" else:"local_output"
    let address=if rule.direction=="incoming":"saddr" else:"daddr"
    let verdict=if rule.verdict=="allow":"accept" else:"drop"
    let prefix="add rule inet labwc_filter " & chain & " "
    let suffix=rule.protocol & " dport " & $rule.port & " counter " & verdict &
      " comment \"firewall-security " & rule.id & "\"\n"
    case rule.scope
    of "any":result.add(prefix & suffix)
    of "lan":
      result.add(prefix & "ip " & address & " " & lan4 & " " & suffix)
      result.add(prefix & "ip6 " & address & " " & lan6 & " " & suffix)
    of "ip":
      let family=if ':' in rule.cidr:"ip6" else:"ip"
      result.add(prefix & family & " " & address & " " & rule.cidr & " " & suffix)
    else:invalid()
  if rules.len==0:result.add("# No Computer Management firewall rules are configured.\n")

proc prepareRuleFiles*(rules:openArray[FirewallRule]):tuple[state,fragment:string] =
  ## Both files are derived from exactly the same canonical rule sequence.
  ## Keep validation here, before any candidate or recovery file is created.
  admitRules(rules)
  result.state = serializeAdmitted(rules)
  result.fragment = renderAdmitted(rules)

proc serializeRules*(rules:seq[FirewallRule]):string =
  admitRules(rules)
  serializeAdmitted(rules)

proc renderFragment*(rules:seq[FirewallRule]):string =
  admitRules(rules)
  renderAdmitted(rules)

proc policySelfTest*():bool =
  for (raw,expected) in [("192.168.1.15/24","192.168.1.0/24"),
      ("192.168.1.15/255.255.255.0","192.168.1.0/24"),
      ("192.168.1.15/0.0.0.255","192.168.1.0/24"),
      ("192.168.1.15","192.168.1.15/32"),
      ("192.168.1.15/0.0.0.0","0.0.0.0/0"),
      ("192.168.1.15/255.255.255.255","192.168.1.15/32"),
      ("2001:0DB8:0:1:0:0:0:7/64","2001:db8:0:1::/64"),
      ("2001:db8:0:0:1:0:0:1","2001:db8::1:0:0:1/128"),
      ("2001:db8:1:2:3:4:5:0","2001:db8:1:2:3:4:5:0/128"),
      ("::ffff:192.0.2.1","::ffff:c000:201/128"),("::/0","::/0")]:
    if normalizeCidr(raw)!=expected:return false
  for bad in ["127.0.0.1/33","::/129","fe80::1%eth0","1.2.3.4/255.0.255.0",
              "1.2.3.4/24\n","1.2.3.4; flush ruleset","01.2.3.4","::/"]:
    var rejected=false
    try:discard normalizeCidr(bad)
    except ValueError:rejected=true
    if not rejected:return false
  let rows=parseRules("rule-0001\tincoming\tallow\ttcp\t00443\tlan\t-\n")
  if rows.len!=1 or rows[0].port!=443 or nextRuleId(rows)!="rule-0002":return false
  let fragment=renderFragment(rows)
  let prepared = prepareRuleFiles(rows)
  if parseRules(prepared.state) != rows or prepared.state != serializeRules(rows) or
      prepared.fragment != fragment: return false
  let empty = prepareRuleFiles(newSeq[FirewallRule]())
  if parseRules(empty.state).len != 0 or empty.fragment != renderFragment(@[]): return false
  let outgoing=normalizeRule(["outgoing","block","udp","53","ip","2001:db8::7/64"])
  if outgoing.cidr!="2001:db8::/64":return false
  var outgoingRule=outgoing
  outgoingRule.id="rule-0002"
  if "local_output ip6 daddr 2001:db8::/64 udp dport 53 counter drop" notin
      renderFragment(@[outgoingRule]):return false
  if fragment.count("comment \"firewall-security rule-0001\"")!=2 or
      "local_input ip saddr " notin fragment or "local_input ip6 saddr " notin fragment:return false
  var malformedId = rows[0]
  malformedId.id = "#hidden"
  var malformedScope = rows[0]
  malformedScope.scope = "lan\n#hidden"
  var noncanonical = outgoingRule
  noncanonical.cidr = "2001:db8::7/64"
  for bad in [@[malformedId], @[malformedScope], @[noncanonical], @[rows[0], rows[0]]]:
    var rejected = false
    try: discard prepareRuleFiles(bad)
    except ValueError: rejected = true
    if not rejected: return false
  for bad in [serializeRules(rows) & serializeRules(rows), "rule-0001\tincoming\tallow\ttcp\t0\tany\t-\n",
              "rule-0001\toutgoing\tblock\tudp\t53\tany\t1.1.1.1\n"]:
    var rejected=false
    try:discard parseRules(bad)
    except ValueError:rejected=true
    if not rejected:return false
  true
