## Fixed Calix v1 local-calendar database adapter. No network, credentials,
## raw UI SQL, schema changes or writes to online calendars. The caller owns
## the transaction; only the coordinator journal can authorize COMMIT.
import std/[options,strutils,tables,times,unicode]
import posix
import "../labwc-appearance/sha256_identity"
import ./[identity,presentation,remote_form,local_time]

type
  SqlDb {.importc:"sqlite3",header:"<sqlite3.h>",incompleteStruct.}=object
  SqlStmt {.importc:"sqlite3_stmt",header:"<sqlite3.h>",incompleteStruct.}=object
  CalixDb* = object
    db:ptr SqlDb
    path*, identity*:string
  CalixCalendar* = object
    id*:int64
    choice*:CollectionChoice
  CalixEvent* = object
    id*,calendarId*:int64
    visible*:bool
    row*:ViewRow
    description*,calendarLabel*:string
    form*:Option[RemoteForm]
  CalixSchedule* = object
    start*,finish*,recurrence*:string
    allDay*:bool

{.push importc,cdecl,header:"<sqlite3.h>".}
proc sqlite3_open_v2(path:cstring; db:ptr ptr SqlDb; flags:cint; vfs:cstring):cint
proc sqlite3_close(db:ptr SqlDb):cint
proc sqlite3_busy_timeout(db:ptr SqlDb; ms:cint):cint
proc sqlite3_step(stmt:ptr SqlStmt):cint
proc sqlite3_finalize(stmt:ptr SqlStmt):cint
proc sqlite3_bind_int64(stmt:ptr SqlStmt; index:cint; value:int64):cint
proc sqlite3_bind_null(stmt:ptr SqlStmt; index:cint):cint
proc sqlite3_column_type(stmt:ptr SqlStmt; index:cint):cint
proc sqlite3_column_int64(stmt:ptr SqlStmt; index:cint):int64
proc sqlite3_column_bytes(stmt:ptr SqlStmt; index:cint):cint
proc sqlite3_changes(db:ptr SqlDb):cint
proc sqlite3_last_insert_rowid(db:ptr SqlDb):int64
{.pop.}

{.emit: """
#include <sqlite3.h>
#include <glib.h>
#include <stdint.h>
#include <inttypes.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
/* Refuse indirect paths, foreign owners, nonregular files, multiple links,
 * and group/other writers. Calix itself uses the standard SQLite unix VFS;
 * do not replace its lock protocol or manipulate its WAL/SHM files. */
static int lc_calix_file(const char *path, int optional, struct stat *out) {
    struct stat s;
    if(lstat(path,&s))return optional && errno==ENOENT;
    if(!S_ISREG(s.st_mode)||s.st_uid!=getuid()||s.st_nlink!=1||(s.st_mode&0022))return 0;
    if(out)*out=s;
    return 1;
}
static int lc_calix_identity(const char *path,char *out,size_t cap) {
    char resolved[PATH_MAX],dir[PATH_MAX],side[PATH_MAX];
    struct stat s,d;
    size_t n=strlen(path);
    if(n>=sizeof dir || !realpath(path,resolved) || strcmp(path,resolved))return 0;
    memcpy(dir,path,n+1);
    char *slash=strrchr(dir,'/');
    if(!slash)return 0;
    *slash=0;
    for(int i=0;i<3;i++){
        if(lstat(dir,&d)||!S_ISDIR(d.st_mode)||d.st_uid!=getuid()||(d.st_mode&0022))return 0;
        slash=strrchr(dir,'/');
        if(!slash)return 0;
        *slash=0;
    }
    if(!lc_calix_file(path,0,&s))return 0;
    const char *suffixes[]={"-wal","-shm","-journal"};
    for(unsigned i=0;i<sizeof suffixes/sizeof suffixes[0];i++){
        int r=snprintf(side,sizeof side,"%s%s",path,suffixes[i]);
        if(r<0||(size_t)r>=sizeof side||!lc_calix_file(side,1,NULL))return 0;
    }
    int r=snprintf(out,cap,"%" PRIuMAX ":%" PRIuMAX,(uintmax_t)s.st_dev,(uintmax_t)s.st_ino);
    return r>0&&(size_t)r<cap;
}
/* Keep SQLite's const-qualified tail and text pointers on the C side.
 * All SQL is supplied by the fixed adapter; no tail is consumed. */
static int lc_calix_prepare(sqlite3 *db,const char *sql,int size,sqlite3_stmt **stmt) {
    return sqlite3_prepare_v2(db,sql,size,stmt,NULL);
}
static int lc_calix_copy_text(sqlite3_stmt *stmt,int col,void *output,int length) {
    const unsigned char *raw=sqlite3_column_text(stmt,col);
    if(!raw || length<0 || sqlite3_column_bytes(stmt,col)!=length)return 0;
    if(length>0) {
        if(!output)return 0;
        memcpy(output,raw,(size_t)length);
    }
    return 1;
}
static int lc_calix_bind(sqlite3_stmt *stmt,int index,const char *value,int size) {
    return sqlite3_bind_text(stmt,index,value,size,SQLITE_TRANSIENT);
}
static int lc_calix_progress(void *data) {
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now))return 1;
    return (int64_t)now.tv_sec*1000+now.tv_nsec/1000000>=*(const int64_t *)data;
}
static int lc_calix_configure(sqlite3 *db,int64_t *deadline) {
    if(sqlite3_db_config(db,SQLITE_DBCONFIG_DEFENSIVE,1,NULL)!=SQLITE_OK ||
       sqlite3_db_config(db,SQLITE_DBCONFIG_TRUSTED_SCHEMA,0,NULL)!=SQLITE_OK ||
       sqlite3_db_config(db,SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,0,NULL)!=SQLITE_OK)return 0;
    sqlite3_limit(db,SQLITE_LIMIT_LENGTH,1024*1024);
    sqlite3_limit(db,SQLITE_LIMIT_ATTACHED,0);
    sqlite3_progress_handler(db,1000,lc_calix_progress,deadline);
    return 1;
}
""".}
proc identityRaw(path:cstring; output:ptr char; cap:csize_t):cint {.importc:"lc_calix_identity",nodecl.}
proc prepareRaw(db:ptr SqlDb; sql:cstring; size:cint; stmt:ptr ptr SqlStmt):cint {.importc:"lc_calix_prepare",nodecl.}
proc copyTextRaw(stmt:ptr SqlStmt; col:cint; output:pointer; length:cint):cint {.importc:"lc_calix_copy_text",nodecl.}
proc bindRaw(stmt:ptr SqlStmt; index:cint; value:cstring; size:cint):cint {.importc:"lc_calix_bind",nodecl.}
proc configureRaw(db:ptr SqlDb; deadline:ptr int64):cint {.importc:"lc_calix_configure",nodecl.}

const
  SqlOk=0.cint
  SqlRow=100.cint
  SqlDone=101.cint
  SqlInteger=1.cint
  SqlText=3.cint
  SqlNull=5.cint
  SqlReadOnly=1.cint
  SqlReadWrite=2.cint
  SqlNoFollow=0x01000000.cint
  MaxCalendarRows=64
  MaxCalixEvents=500

proc refuse() {.noreturn.}=raise newException(ValueError,"Calix local database refused")
proc check(rc:cint) =
  if rc!=SqlOk:refuse()
proc close*(owner:var CalixDb) =
  if owner.db!=nil:
    discard sqlite3_close(owner.db)
    owner.db=nil
proc `=destroy`*(owner: CalixDb) {.raises: [].} =
  if owner.db != nil:
    discard sqlite3_close(owner.db)
  `=destroy`(owner.path)
  `=destroy`(owner.identity)
proc `=copy`*(dest: var CalixDb; source: CalixDb) {.error: "Calix database ownership is move-only".}

proc fileIdentity(path:string):string =
  var output:array[96,char]
  if identityRaw(path.cstring,addr output[0],csize_t(output.len))!=1:refuse()
  $cast[cstring](addr output[0])
proc verifyIdentity*(owner:CalixDb) =
  if fileIdentity(owner.path)!=owner.identity:refuse()

proc statement(owner:CalixDb; sql:string):ptr SqlStmt =
  if owner.db==nil:refuse()
  check(prepareRaw(owner.db,sql.cstring,cint(sql.len),addr result))
  if result==nil:refuse()
proc next(stmt:ptr SqlStmt):bool =
  let rc=sqlite3_step(stmt)
  if rc==SqlRow:return true
  if rc!=SqlDone:refuse()
proc execute*(owner:CalixDb; sql:string) =
  let stmt=owner.statement(sql)
  defer:discard sqlite3_finalize(stmt)
  if stmt.next():refuse()
proc integer(stmt:ptr SqlStmt; col:cint):int64 =
  if sqlite3_column_type(stmt,col)!=SqlInteger:refuse()
  sqlite3_column_int64(stmt,col)
proc value(stmt:ptr SqlStmt; col:cint; limit:int; nullable=false):string =
  let kind=sqlite3_column_type(stmt,col)
  if kind==SqlNull and nullable:return ""
  if kind!=SqlText:refuse()
  let length=sqlite3_column_bytes(stmt,col)
  if length<0 or int(length)>limit:refuse()
  result=newString(int(length))
  let output=if length>0:cast[pointer](addr result[0]) else:nil
  if copyTextRaw(stmt,col,output,length) != 1:refuse()
  if '\0' in result or validateUtf8(result) != -1:refuse()
proc textParam(stmt:ptr SqlStmt; col:cint; text:string; nullable=false) =
  if text.len==0 and nullable:check(sqlite3_bind_null(stmt,col))
  else:check(bindRaw(stmt,col,text.cstring,cint(text.len)))
proc scalar(owner:CalixDb; sql:string):int64 =
  let stmt=owner.statement(sql)
  defer:discard sqlite3_finalize(stmt)
  if not stmt.next():refuse()
  result=stmt.integer(0)
  if stmt.next():refuse()

proc openCalix*(home:string; write:bool; deadline:var int64):CalixDb =
  if getuid()==0 or getuid()!=geteuid():refuse()
  result.path=home & "/.local/share/calix/calix.sqlite3"
  result.identity=fileIdentity(result.path)
  check(sqlite3_open_v2(result.path.cstring,addr result.db,
    (if write:SqlReadWrite else:SqlReadOnly) or SqlNoFollow,nil))
  if configureRaw(result.db,addr deadline)!=1:refuse()
  check(sqlite3_busy_timeout(result.db,750))
  result.execute("PRAGMA temp_store=MEMORY")
  result.execute("PRAGMA foreign_keys=ON")
  if result.scalar("PRAGMA foreign_keys")!=1:refuse()
  let stmt=result.statement("PRAGMA journal_mode")
  defer:discard sqlite3_finalize(stmt)
  if not stmt.next() or stmt.value(0,16)!="wal" or stmt.next():refuse()
  if write:result.execute("PRAGMA synchronous=FULL")
  result.verifyIdentity()

proc normalized(sql:string):string =
  # Preserve literal bytes, including whitespace and case. The observed
  # v1 DDL has no quoted identifiers; normalization applies only to SQL
  # syntax outside the empty string literal.
  var literal=false
  for ch in sql:
    if ch=='\'':
      literal=not literal
      result.add(ch)
    elif literal:result.add(ch)
    elif ch notin {' ','\t','\r','\n'}:result.add(ch.toLowerAscii)
  if literal:refuse()

proc verifySchema*(owner:CalixDb) =
  if owner.scalar("PRAGMA user_version")!=1 or owner.scalar("PRAGMA application_id")!=0:refuse()
  let expected={
    "accounts":"CREATE TABLE accounts (id INTEGER PRIMARY KEY, provider TEXT NOT NULL, provider_account_id TEXT NOT NULL, display_name TEXT NOT NULL, token_key TEXT NOT NULL, server_url TEXT, last_sync_at TEXT, last_sync_error TEXT)",
    "calendars":"CREATE TABLE calendars (id INTEGER PRIMARY KEY, name TEXT NOT NULL, color TEXT NOT NULL, account_id INTEGER REFERENCES accounts(id), google_calendar_id TEXT, visible INTEGER NOT NULL DEFAULT 1, icloud_calendar_id TEXT)",
    "events":"CREATE TABLE events (id INTEGER PRIMARY KEY, calendar_id INTEGER NOT NULL REFERENCES calendars(id), title TEXT NOT NULL, start_at TEXT NOT NULL, end_at TEXT NOT NULL, all_day INTEGER NOT NULL DEFAULT 0, location TEXT, notes TEXT, google_event_id TEXT, icloud_event_id TEXT, recurrence TEXT, reminder_minutes INTEGER, attendees TEXT, local_edit INTEGER NOT NULL DEFAULT 0)",
    "app_settings":"CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "events_start_at":"CREATE INDEX events_start_at ON events(start_at)",
    "accounts_identity":"CREATE UNIQUE INDEX accounts_identity ON accounts(provider, provider_account_id, COALESCE(server_url, ''))",
    "accounts_token_key":"CREATE UNIQUE INDEX accounts_token_key ON accounts(token_key)",
    "calendars_google_account_id":"CREATE UNIQUE INDEX calendars_google_account_id ON calendars(account_id, google_calendar_id) WHERE account_id IS NOT NULL AND google_calendar_id IS NOT NULL",
    "events_google_calendar_id":"CREATE UNIQUE INDEX events_google_calendar_id ON events(calendar_id, google_event_id) WHERE google_event_id IS NOT NULL",
    "calendars_icloud_account_id":"CREATE UNIQUE INDEX calendars_icloud_account_id ON calendars(account_id, icloud_calendar_id) WHERE account_id IS NOT NULL AND icloud_calendar_id IS NOT NULL",
    "events_icloud_calendar_id":"CREATE UNIQUE INDEX events_icloud_calendar_id ON events(calendar_id, icloud_event_id) WHERE icloud_event_id IS NOT NULL"
  }.toTable
  var seen=initTable[string,bool]()
  let stmt=owner.statement("SELECT type,name,tbl_name,sql FROM sqlite_schema")
  defer:discard sqlite3_finalize(stmt)
  while stmt.next():
    let kind=stmt.value(0,32)
    let name=stmt.value(1,128)
    if name=="sqlite_autoindex_app_settings_1":
      if kind!="index" or stmt.value(2,128)!="app_settings" or sqlite3_column_type(stmt,3)!=SqlNull:refuse()
      continue
    if not expected.hasKey(name) or seen.hasKey(name) or kind notin ["table","index"]:refuse()
    if normalized(stmt.value(3,4096))!=normalized(expected[name]):refuse()
    seen[name]=true
  if seen.len!=expected.len:refuse()
  owner.verifyIdentity()

const LocalCalendarPredicate="c.account_id IS NULL AND c.google_calendar_id IS NULL AND c.icloud_calendar_id IS NULL"
proc framed(parts:openArray[string]):string =
  for part in parts:result.add($part.len & ":" & part)
proc display(value:string; multiline=false):string =
  for ch in value:
    if ord(ch)<32 or ord(ch)==127:
      if multiline and ch in {'\n','\t'}:result.add(ch)
      else:result.add(' ')
    else:result.add(ch)
proc calendars*(owner:CalixDb):seq[CalixCalendar] =
  let stmt=owner.statement("SELECT c.id,c.name,c.color,c.visible FROM calendars c WHERE " &
    LocalCalendarPredicate & " ORDER BY c.id LIMIT 65")
  defer:discard sqlite3_finalize(stmt)
  while stmt.next():
    if result.len>=MaxCalendarRows:refuse()
    let id=stmt.integer(0)
    let name=stmt.value(1,1024)
    let color=stmt.value(2,128)
    let visible=stmt.integer(3)
    if id<=0 or name.len==0 or visible notin 0'i64..1'i64:refuse()
    let token=rowToken(sha256Hex(framed(["calix-calendar-v1",owner.identity,$id,name,color,$visible]))[0..<32])
    result.add(CalixCalendar(id:id,choice:CollectionChoice(token:token,name:display(name))))
proc revisionFor(parts:openArray[string]):Revision =
  # 60 bits fit signed JSON integers without risking overflow.
  revision(parseHexInt(sha256Hex(framed(parts))[0..<15]).int64+1)
proc calendarDate(raw:string; allDay:bool; zone:LocalZone):string =
  let compact=parseRemoteDateInput(raw)
  validateDate(compact,true)
  if not allDay:return compact
  let civil=parseCivil(raw[0..<19])
  var utcZone=openZone("UTC")
  let instant=utcZone.resolve(civil).epoch
  let local=zone.project(instant).civil
  if local.hour!=0 or local.minute!=0 or local.second!=0:refuse()
  civilText(local)[0..<10].replace("-","")

proc eventForm(title,start,finish,location,notes,rule:string; allDay:bool;
               zone:LocalZone):RemoteForm =
  let recurrence=case rule
    of "":remoteOnce
    of "FREQ=DAILY":remoteDaily
    of "FREQ=WEEKLY":remoteWeekly
    of "FREQ=MONTHLY":remoteMonthly
    of "FREQ=YEARLY":remoteYearly
    else:refuse()
  result=RemoteForm(summary:title,description:notes,location:location,
    start:calendarDate(start,allDay,zone),finish:calendarDate(finish,allDay,zone),
    recurrence:recurrence)
  result.validate(eventKind)

const CalixEventSelect="SELECT e.id,e.calendar_id,e.title,e.start_at,e.end_at,e.all_day,e.location,e.notes,e.recurrence,e.reminder_minutes,c.name,e.attendees,e.local_edit,c.visible FROM events e JOIN calendars c ON c.id=e.calendar_id WHERE " &
    LocalCalendarPredicate & " AND e.google_event_id IS NULL AND e.icloud_event_id IS NULL"

proc readEvent(owner:CalixDb; stmt:ptr SqlStmt; zone:LocalZone):CalixEvent =
  let id=stmt.integer(0)
  let calendar=stmt.integer(1)
  let title=stmt.value(2,4096)
  let start=stmt.value(3,32)
  let finish=stmt.value(4,32)
  let allDay=stmt.integer(5)
  let location=stmt.value(6,4096,true)
  let notes=stmt.value(7,16384,true)
  let rule=stmt.value(8,1024,true)
  let reminder=if sqlite3_column_type(stmt,9)==SqlNull:"" else: $stmt.integer(9)
  let name=stmt.value(10,1024)
  let attendees=stmt.value(11,16384,true)
  let localEdit=stmt.integer(12)
  let visible=stmt.integer(13)
  if id<=0 or calendar<=0 or allDay notin 0'i64..1'i64 or visible notin 0'i64..1'i64:refuse()
  let token=rowToken(sha256Hex(framed(["calix-event-v1",owner.identity,$calendar,$id]))[0..<32])
  let rev=revisionFor([title,start,finish,$allDay,location,notes,rule,reminder,name,attendees,$localEdit,$visible])
  var form=none(RemoteForm)
  if localEdit==0:
    try:form=some(eventForm(title,start,finish,location,notes,rule,allDay==1,zone))
    except CatchableError:discard
  let subtitle=display(name & " | " & start & " - " & finish &
    (if allDay==1:" | All day" else:"") & (if rule.len>0:" | " & rule else:"") &
    (if reminder.len>0:" | Reminder " & reminder & " min" else:""))
  result=CalixEvent(id:id,calendarId:calendar,visible:visible==1,
    row:ViewRow(token:token,revision:rev,kind:eventRow,state:currentRow,
    editable:form.isSome,title:(if form.isSome:title else:display(title)),subtitle:subtitle),
    description:(if form.isSome:notes else:display(notes,true)),calendarLabel:display(name),form:form)


proc byId*(owner:CalixDb; calendarId,eventId:int64):CalixEvent =
  if calendarId<=0 or eventId<=0:refuse()
  let stmt=owner.statement(CalixEventSelect & " AND e.calendar_id=? AND e.id=?")
  defer:discard sqlite3_finalize(stmt)
  check(sqlite3_bind_int64(stmt,1,calendarId))
  check(sqlite3_bind_int64(stmt,2,eventId))
  var zone=openSystemZone()
  if not stmt.next():refuse()
  result=readEvent(owner,stmt,zone)
  if stmt.next():refuse()

proc locator*(event:CalixEvent):CalixLocator =
  CalixLocator(calendarId:event.calendarId,eventId:event.id,revision:event.row.revision)

proc events*(owner:CalixDb; popup=false; rangeStart=""; rangeEnd=""):seq[CalixEvent] =
  let range=if popup:" AND c.visible=1 AND ((e.recurrence IS NOT NULL AND e.recurrence<>'' AND e.start_at<?) OR (e.start_at<? AND e.end_at>?))" else:""
  let stmt=owner.statement(CalixEventSelect & range & " ORDER BY e.start_at DESC,e.id DESC LIMIT " & (if popup:"1001" else:"500"))
  defer:discard sqlite3_finalize(stmt)
  if popup:
    stmt.textParam(1,rangeEnd)
    stmt.textParam(2,rangeEnd)
    stmt.textParam(3,rangeStart)
  var zone=openSystemZone()
  while stmt.next():
    if result.len>=(if popup:1001 else:MaxCalixEvents):refuse()
    result.add(readEvent(owner,stmt,zone))

proc isoUtc(raw:string):string =
  validateDate(raw,true)
  raw[0..<4] & "-" & raw[4..<6] & "-" & raw[6..<8] & "T" &
    raw[9..<11] & ":" & raw[11..<13] & ":" & raw[13..<15] & "Z"
proc midnight(raw:string; zone:LocalZone):string =
  validateDate(raw)
  if raw.len!=8:refuse()
  let civil=parseCivil(raw[0..<4] & "-" & raw[4..<6] & "-" & raw[6..<8] & "T00:00:00")
  fromUnix(zone.resolve(civil).epoch).utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'")
proc calixSchedule*(form:RemoteForm; zoneName:string = ""):CalixSchedule =
  form.validate(eventKind)
  result.allDay=form.start.len==8
  if result.allDay:
    var zone=if zoneName.len==0:openSystemZone() else:openZone(zoneName)
    result.start=midnight(form.start,zone)
    result.finish=midnight(form.finish,zone)
  else:
    result.start=isoUtc(form.start)
    result.finish=isoUtc(form.finish)
  if result.finish<=result.start:refuse()
  result.recurrence=case form.recurrence
    of remoteOnce:""
    of remoteDaily:"FREQ=DAILY"
    of remoteWeekly:"FREQ=WEEKLY"
    of remoteMonthly:"FREQ=MONTHLY"
    of remoteYearly:"FREQ=YEARLY"

proc insertEvent*(owner:CalixDb; destination:RowToken; form:RemoteForm):CalixEvent {.discardable.} =
  ## Caller holds BEGIN IMMEDIATE and verified schema; re-resolve opaque
  ## collection token within this same transaction. No implicit calendar.
  var id=0'i64
  for calendar in owner.calendars():
    if string(calendar.choice.token)==string(destination):id=calendar.id
  if id<=0:refuse()
  let schedule=calixSchedule(form)
  let stmt=owner.statement("INSERT INTO events(calendar_id,title,start_at,end_at,all_day,location,notes,recurrence,reminder_minutes,local_edit) SELECT c.id,?,?,?,?,?,?,?,?,0 FROM calendars c WHERE c.id=? AND " & LocalCalendarPredicate)
  defer:discard sqlite3_finalize(stmt)
  stmt.textParam(1,form.summary)
  stmt.textParam(2,schedule.start)
  stmt.textParam(3,schedule.finish)
  check(sqlite3_bind_int64(stmt,4,if schedule.allDay:1 else:0))
  stmt.textParam(5,form.location,true)
  stmt.textParam(6,form.description,true)
  stmt.textParam(7,schedule.recurrence,true)
  check(sqlite3_bind_null(stmt,8))
  check(sqlite3_bind_int64(stmt,9,id))
  if stmt.next() or sqlite3_changes(owner.db)!=1:refuse()
  owner.verifyIdentity()
  result=owner.byId(id,sqlite3_last_insert_rowid(owner.db))
  if result.form.isNone or result.form.get()!=form:refuse()

proc selectedEvent*(owner:CalixDb; token:RowToken; observed:Revision):CalixEvent =
  for event in owner.events():
    if string(event.row.token)==string(token) and int64(event.row.revision)==int64(observed):
      if event.form.isNone:refuse()
      return event
  refuse()

const LocalEventGuard=" WHERE id=? AND calendar_id=? AND google_event_id IS NULL AND icloud_event_id IS NULL AND local_edit=0 AND EXISTS (SELECT 1 FROM calendars c WHERE c.id=events.calendar_id AND " & LocalCalendarPredicate & ")"

proc updateEvent*(owner:CalixDb; token:RowToken; observed:Revision; form:RemoteForm):CalixEvent {.discardable.} =
  # Resolve the current full row revision under BEGIN IMMEDIATE. Preserve
  # all vendor-managed metadata, including existing Calix-native reminders.
  let previous=owner.selectedEvent(token,observed)
  let schedule=calixSchedule(form)
  let stmt=owner.statement("UPDATE events SET title=?,start_at=?,end_at=?,all_day=?,location=?,notes=?,recurrence=?" & LocalEventGuard)
  defer:discard sqlite3_finalize(stmt)
  stmt.textParam(1,form.summary)
  stmt.textParam(2,schedule.start)
  stmt.textParam(3,schedule.finish)
  check(sqlite3_bind_int64(stmt,4,if schedule.allDay:1 else:0))
  stmt.textParam(5,form.location,true)
  stmt.textParam(6,form.description,true)
  stmt.textParam(7,schedule.recurrence,true)
  check(sqlite3_bind_int64(stmt,8,previous.id))
  check(sqlite3_bind_int64(stmt,9,previous.calendarId))
  if stmt.next() or sqlite3_changes(owner.db)!=1:refuse()
  owner.verifyIdentity()
  result=owner.byId(previous.calendarId,previous.id)
  if result.form.isNone or result.form.get()!=form:refuse()

proc deleteEvent*(owner:CalixDb; token:RowToken; observed:Revision):CalixEvent {.discardable.} =
  let previous=owner.selectedEvent(token,observed)
  let stmt=owner.statement("DELETE FROM events" & LocalEventGuard)
  defer:discard sqlite3_finalize(stmt)
  check(sqlite3_bind_int64(stmt,1,previous.id))
  check(sqlite3_bind_int64(stmt,2,previous.calendarId))
  if stmt.next() or sqlite3_changes(owner.db)!=1:refuse()
  owner.verifyIdentity()

  result=previous
