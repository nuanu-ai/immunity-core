-- A store of format 17, as SQLite's text dump. It is a test fixture, made once and never edited.
-- format-17.findings.json beside it is what `immunity findings --json` prints on it at
-- 2026-10-07T10:00:00Z (1791367200).
--
-- A test opened format-16.sql through the migration to format 17 and listed its findings.
-- The store was dumped with `/usr/bin/sqlite3 store.db .dump`.
PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO meta VALUES('format_version','17');
INSERT INTO meta VALUES('store_id','c2c6d0504d2d97ee909d40526075c71b');
INSERT INTO meta VALUES('machine','machine:example-mac');
INSERT INTO meta VALUES('machine_name','example-mac');
INSERT INTO meta VALUES('event_level_awake','00000000-0000-4000-8000-000000000014 86400 1791363540 0');
CREATE TABLE entity_type (
    name   TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('used', 'reserved'))
);
INSERT INTO entity_type VALUES('machine','used');
INSERT INTO entity_type VALUES('container','used');
INSERT INTO entity_type VALUES('checkout','used');
INSERT INTO entity_type VALUES('component','used');
INSERT INTO entity_type VALUES('repository','reserved');
INSERT INTO entity_type VALUES('service','reserved');
INSERT INTO entity_type VALUES('account','reserved');
INSERT INTO entity_type VALUES('domain','reserved');
INSERT INTO entity_type VALUES('key','reserved');
INSERT INTO entity_type VALUES('party','reserved');
INSERT INTO entity_type VALUES('file','used');
INSERT INTO entity_type VALUES('check','used');
INSERT INTO entity_type VALUES('admin_entry','used');
INSERT INTO entity_type VALUES('trust','used');
INSERT INTO entity_type VALUES('ssh_sign_in','used');
INSERT INTO entity_type VALUES('program','used');
CREATE TABLE predicate (
    name        TEXT PRIMARY KEY,
    object_kind TEXT CHECK (object_kind IN ('entity', 'literal')),
    status      TEXT NOT NULL CHECK (status IN ('used', 'reserved'))
);
INSERT INTO predicate VALUES('located_on','entity','used');
INSERT INTO predicate VALUES('part_of','entity','used');
INSERT INTO predicate VALUES('has_version','literal','used');
INSERT INTO predicate VALUES('runs_os','literal','used');
INSERT INTO predicate VALUES('runs_kernel','literal','used');
INSERT INTO predicate VALUES('runs_image','literal','used');
INSERT INTO predicate VALUES('known_as','literal','used');
INSERT INTO predicate VALUES('same_as','entity','used');
INSERT INTO predicate VALUES('relation_to_owner','literal','used');
INSERT INTO predicate VALUES('built_from','literal','used');
INSERT INTO predicate VALUES('runs_release','literal','used');
INSERT INTO predicate VALUES('release_codename','literal','used');
INSERT INTO predicate VALUES('runs_kernel_package','literal','used');
INSERT INTO predicate VALUES('watched_as','literal','used');
INSERT INTO predicate VALUES('has_content','literal','used');
INSERT INTO predicate VALUES('links_to','literal','used');
INSERT INTO predicate VALUES('copy_of',NULL,'reserved');
INSERT INTO predicate VALUES('reachable_from',NULL,'reserved');
INSERT INTO predicate VALUES('installed_at','literal','used');
INSERT INTO predicate VALUES('signed_by','literal','used');
INSERT INTO predicate VALUES('has_seal','literal','used');
INSERT INTO predicate VALUES('has_digest','literal','used');
INSERT INTO predicate VALUES('matches_indicator','literal','used');
INSERT INTO predicate VALUES('started_by','entity','used');
INSERT INTO predicate VALUES('runs_platform','literal','used');
INSERT INTO predicate VALUES('has_lockfile','literal','used');
INSERT INTO predicate VALUES('holds_autorun_point','literal','used');
INSERT INTO predicate VALUES('account_on','entity','used');
INSERT INTO predicate VALUES('has_uid','literal','used');
INSERT INTO predicate VALUES('hidden_from_login_window','literal','used');
INSERT INTO predicate VALUES('in_administrators_group','literal','used');
INSERT INTO predicate VALUES('authentication_authority','literal','used');
INSERT INTO predicate VALUES('password_attribute','literal','used');
INSERT INTO predicate VALUES('guest_account','literal','used');
INSERT INTO predicate VALUES('executable','literal','used');
CREATE TABLE basis_kind (
    name     TEXT PRIMARY KEY,
    strength INTEGER NOT NULL UNIQUE  -- 1 is strongest
);
INSERT INTO basis_kind VALUES('observed',1);
INSERT INTO basis_kind VALUES('declared',2);
INSERT INTO basis_kind VALUES('mentioned',3);
CREATE TABLE coverage_kind (
    name TEXT PRIMARY KEY
);
INSERT INTO coverage_kind VALUES('brew packages');
INSERT INTO coverage_kind VALUES('checkouts under the home folder');
INSERT INTO coverage_kind VALUES('lockfile dependencies');
INSERT INTO coverage_kind VALUES('system packages');
INSERT INTO coverage_kind VALUES('containers');
INSERT INTO coverage_kind VALUES('container version variables');
INSERT INTO coverage_kind VALUES('wordpress core version');
INSERT INTO coverage_kind VALUES('container contents');
INSERT INTO coverage_kind VALUES('ssh configuration');
INSERT INTO coverage_kind VALUES('known hosts');
INSERT INTO coverage_kind VALUES('tailnet peers');
INSERT INTO coverage_kind VALUES('machines under several names');
INSERT INTO coverage_kind VALUES('checkouts in agent working folders');
INSERT INTO coverage_kind VALUES('own names and addresses');
INSERT INTO coverage_kind VALUES('sweep visit');
INSERT INTO coverage_kind VALUES('system package sources');
INSERT INTO coverage_kind VALUES('system release');
INSERT INTO coverage_kind VALUES('running kernel package');
INSERT INTO coverage_kind VALUES('launch agents and daemons');
INSERT INTO coverage_kind VALUES('shell profiles of zsh and bash');
INSERT INTO coverage_kind VALUES('ssh access files');
INSERT INTO coverage_kind VALUES('hooks in the checkout''s .git folder');
INSERT INTO coverage_kind VALUES('content of a watched file');
INSERT INTO coverage_kind VALUES('application bundles in /Applications and ~/Applications');
INSERT INTO coverage_kind VALUES('Homebrew kegs');
INSERT INTO coverage_kind VALUES('global npm packages');
INSERT INTO coverage_kind VALUES('code kept by applications not signed by Apple under ~/Library/Application Support');
INSERT INTO coverage_kind VALUES('software of package managers this version does not read');
INSERT INTO coverage_kind VALUES('editor tasks set to run when a checkout''s folder is opened');
INSERT INTO coverage_kind VALUES('other ways a checkout runs code by itself');
INSERT INTO coverage_kind VALUES('indicator list given as a file');
INSERT INTO coverage_kind VALUES('indicators matched against watched files and texts read in checkouts');
INSERT INTO coverage_kind VALUES('indicators against what this build does not match them with');
INSERT INTO coverage_kind VALUES('folders macOS asks permission for');
INSERT INTO coverage_kind VALUES('running programs of this user, sampled');
INSERT INTO coverage_kind VALUES('internet connections of this user''s programs, sampled');
INSERT INTO coverage_kind VALUES('program starts on this Mac, from Apple''s eslogger');
INSERT INTO coverage_kind VALUES('file events on this Mac, from Apple''s eslogger');
INSERT INTO coverage_kind VALUES('.vscode/settings.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('*.code-workspace of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.vscode/mcp.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.claude/settings.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.claude/settings.local.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.mcp.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.cursor/mcp.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.cursor/hooks.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.gemini/settings.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('package.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.pnpmfile.cjs, .pnpmfile.mjs of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.husky/_/husky.sh of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.devcontainer/devcontainer.json, .devcontainer.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.claude/settings.json, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.claude.json, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/Library/Application Support/Claude/claude_desktop_config.json, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.cursor/mcp.json, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.cursor/hooks.json, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.gemini/settings.json, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.config/husky/init.sh, ~/.huskyrc, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.vscode/extensions, every folder by name');
INSERT INTO coverage_kind VALUES('ways a checkout runs code by itself, as present in each');
INSERT INTO coverage_kind VALUES('other places in the home folder where a tool''s settings run code by itself');
INSERT INTO coverage_kind VALUES('login and logout hooks in the login window''s preferences');
INSERT INTO coverage_kind VALUES('PAM policies and modules, and authorization plugins');
INSERT INTO coverage_kind VALUES('programs that launch agents, daemons and login hooks run');
INSERT INTO coverage_kind VALUES('local accounts');
INSERT INTO coverage_kind VALUES('the sudo policy');
INSERT INTO coverage_kind VALUES('whether a git hook is executable');
INSERT INTO coverage_kind VALUES('trusted certificates');
INSERT INTO coverage_kind VALUES('.codex/config.toml of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('.codex/hooks.json of each checkout, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.codex/config.toml, the part that runs by itself');
INSERT INTO coverage_kind VALUES('~/.codex/hooks.json, the part that runs by itself');
INSERT INTO coverage_kind VALUES('remote access settings');
INSERT INTO coverage_kind VALUES('proxy settings');
INSERT INTO coverage_kind VALUES('cron tables');
CREATE TABLE entity (
    id   TEXT PRIMARY KEY,
    type TEXT NOT NULL REFERENCES entity_type (name)
);
INSERT INTO entity VALUES('machine:example-mac','machine');
INSERT INTO entity VALUES('component:machine:example-mac/brew/jq','component');
INSERT INTO entity VALUES('component:machine:example-mac/brew/example/tools/sync','component');
INSERT INTO entity VALUES('checkout:machine:example-mac/dev/site','checkout');
INSERT INTO entity VALUES('component:checkout:machine:example-mac/dev/site/npm/ansi-regex (unrecorded index)','component');
INSERT INTO entity VALUES('component:checkout:machine:example-mac/dev/site/npm/left-pad (unrecorded index)','component');
INSERT INTO entity VALUES('file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','file');
INSERT INTO entity VALUES('file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','file');
INSERT INTO entity VALUES('file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','file');
INSERT INTO entity VALUES('file:machine:example-mac/.zshrc','file');
INSERT INTO entity VALUES('file:machine:example-mac/.ssh/config','file');
INSERT INTO entity VALUES('file:machine:example-mac/.ssh/authorized_keys','file');
INSERT INTO entity VALUES('file:machine:example-mac/dev/site/.git/hooks/pre-commit','file');
INSERT INTO entity VALUES('file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','file');
INSERT INTO entity VALUES('file:machine:example-mac//Users/example/bin/sync','file');
INSERT INTO entity VALUES('file:machine:example-mac//usr/bin/eslogger','file');
INSERT INTO entity VALUES('machine:build','machine');
INSERT INTO entity VALUES('machine:old-web','machine');
INSERT INTO entity VALUES('machine:build-box.example.org','machine');
INSERT INTO entity VALUES('machine:192.0.2.10','machine');
INSERT INTO entity VALUES('file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','file');
INSERT INTO entity VALUES('file:machine:example-mac/dev/site/.vscode/tasks.json','file');
INSERT INTO entity VALUES('file:machine:example-mac//Users/example/.local/bin/helper','file');
INSERT INTO entity VALUES('file:machine:example-mac//Users/example/.local/bin/node','file');
CREATE TABLE assertion (
    id           INTEGER PRIMARY KEY,
    layer        TEXT NOT NULL CHECK (layer IN ('draft', 'live', 'retracted')),
    subject      TEXT NOT NULL REFERENCES entity (id),
    predicate    TEXT NOT NULL REFERENCES predicate (name),
    object       TEXT NOT NULL,
    reader       TEXT NOT NULL,
    scope        TEXT NOT NULL REFERENCES entity (id),
    kind         TEXT NOT NULL REFERENCES coverage_kind (name),
    source_ref   TEXT NOT NULL,
    basis        TEXT NOT NULL REFERENCES basis_kind (name),
    observed_at  INTEGER NOT NULL,  -- UTC seconds
    run_id       TEXT NOT NULL,
    retracted_at INTEGER,           -- UTC seconds
    retracted_by TEXT,              -- run id
    CHECK ((layer = 'retracted') = (retracted_at IS NOT NULL))
);
INSERT INTO assertion VALUES(1,'live','component:machine:example-mac/brew/jq','part_of','machine:example-mac','brew','machine:example-mac','brew packages','raw/1791100800-000000000/brew.jsonl:1','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(2,'live','component:machine:example-mac/brew/jq','has_version','1.7.1','brew','machine:example-mac','brew packages','raw/1791100800-000000000/brew.jsonl:1','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(3,'live','component:machine:example-mac/brew/example/tools/sync','part_of','machine:example-mac','brew','machine:example-mac','brew packages','raw/1791100800-000000000/brew.jsonl:2','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(4,'live','component:machine:example-mac/brew/example/tools/sync','has_version','2.0.3','brew','machine:example-mac','brew packages','raw/1791100800-000000000/brew.jsonl:2','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(5,'live','checkout:machine:example-mac/dev/site','located_on','machine:example-mac','checkouts','machine:example-mac','checkouts under the home folder','raw/1791100800-000000000/checkouts.txt:1','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(6,'live','checkout:machine:example-mac/dev/site','has_lockfile','package-lock.json','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','package-lock.json','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(7,'live','component:checkout:machine:example-mac/dev/site/npm/ansi-regex (unrecorded index)','part_of','checkout:machine:example-mac/dev/site','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','dev/site/package-lock.json#node_modules/ansi-regex','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(8,'live','component:checkout:machine:example-mac/dev/site/npm/ansi-regex (unrecorded index)','has_version','6.2.2','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','dev/site/package-lock.json#node_modules/ansi-regex','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(9,'live','component:checkout:machine:example-mac/dev/site/npm/left-pad (unrecorded index)','part_of','checkout:machine:example-mac/dev/site','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','dev/site/package-lock.json#node_modules/left-pad','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(10,'live','component:checkout:machine:example-mac/dev/site/npm/left-pad (unrecorded index)','has_version','1.3.0','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','dev/site/package-lock.json#node_modules/left-pad','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(11,'live','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','watched_as','autostart item','watched-places','machine:example-mac','launch agents and daemons','raw/1791100800-000000000/watched-places.txt:1','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(12,'live','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','located_on','machine:example-mac','watched-places','machine:example-mac','launch agents and daemons','raw/1791100800-000000000/watched-places.txt:1','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(13,'live','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','watched_as','autostart item','watched-places','machine:example-mac','launch agents and daemons','raw/1791100800-000000000/watched-places.txt:2','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(14,'live','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','located_on','machine:example-mac','watched-places','machine:example-mac','launch agents and daemons','raw/1791100800-000000000/watched-places.txt:2','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(15,'live','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','watched_as','autostart item','watched-places','machine:example-mac','launch agents and daemons','raw/1791100800-000000000/watched-places.txt:3','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(16,'live','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','located_on','machine:example-mac','watched-places','machine:example-mac','launch agents and daemons','raw/1791100800-000000000/watched-places.txt:3','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(17,'live','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','has_content','sha256:292dbd8f82c739b0367042d3852b329d73883e7f5c24091c0bed197c7ac113b3','watched-places','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','content of a watched file','raw/1791100800-000000000/watched-places.txt:1','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(18,'live','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','has_content','sha256:83bfa6b2703024e5fa50594a22bdd7c942b9b951933e3e2fa3fdcb33bfdeb3b5','watched-places','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','content of a watched file','raw/1791100800-000000000/watched-places.txt:2','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(19,'live','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','has_content','sha256:853424d78c654b919939d578e67112d9252566f5c63208730509e9b323e9e280','watched-places','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','content of a watched file','raw/1791100800-000000000/watched-places.txt:3','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(20,'live','file:machine:example-mac/.zshrc','watched_as','shell profile','watched-places','machine:example-mac','shell profiles of zsh and bash','raw/1791100800-000000000/watched-places.txt:4','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(21,'live','file:machine:example-mac/.zshrc','located_on','machine:example-mac','watched-places','machine:example-mac','shell profiles of zsh and bash','raw/1791100800-000000000/watched-places.txt:4','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(22,'retracted','file:machine:example-mac/.zshrc','has_content','sha256:291018811bf2732d5ba546e269ba163a0bca78d255dedffcc1c34cf9cff0c306','watched-places','file:machine:example-mac/.zshrc','content of a watched file','raw/1791100800-000000000/watched-places.txt:4','observed',1791100800,'1791100800-000000000',1791104400,'1791104400-000000000');
INSERT INTO assertion VALUES(23,'live','file:machine:example-mac/.ssh/config','watched_as','ssh access file','watched-places','machine:example-mac','ssh access files','raw/1791100800-000000000/watched-places.txt:5','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(24,'live','file:machine:example-mac/.ssh/config','located_on','machine:example-mac','watched-places','machine:example-mac','ssh access files','raw/1791100800-000000000/watched-places.txt:5','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(25,'live','file:machine:example-mac/.ssh/authorized_keys','watched_as','ssh access file','watched-places','machine:example-mac','ssh access files','raw/1791100800-000000000/watched-places.txt:6','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(26,'live','file:machine:example-mac/.ssh/authorized_keys','located_on','machine:example-mac','watched-places','machine:example-mac','ssh access files','raw/1791100800-000000000/watched-places.txt:6','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(27,'live','file:machine:example-mac/.ssh/config','has_content','sha256:927ac2878a1a57fcf421ee67bcbbad25266acc385a887a8f9449bbf1187be947','watched-places','file:machine:example-mac/.ssh/config','content of a watched file','raw/1791100800-000000000/watched-places.txt:5','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(28,'live','file:machine:example-mac/.ssh/authorized_keys','has_content','sha256:90835fbf25ace9f61c73407b242f609924065240888fa47a742b42d040306b5b','watched-places','file:machine:example-mac/.ssh/authorized_keys','content of a watched file','raw/1791100800-000000000/watched-places.txt:6','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(29,'live','file:machine:example-mac/dev/site/.git/hooks/pre-commit','watched_as','git hook','watched-places','checkout:machine:example-mac/dev/site','hooks in the checkout''s .git folder','raw/1791100800-000000000/watched-places.txt:7','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(30,'live','file:machine:example-mac/dev/site/.git/hooks/pre-commit','located_on','checkout:machine:example-mac/dev/site','watched-places','checkout:machine:example-mac/dev/site','hooks in the checkout''s .git folder','raw/1791100800-000000000/watched-places.txt:7','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(31,'live','file:machine:example-mac/dev/site/.git/hooks/pre-commit','has_content','sha256:8035ac436714fa3fd268585860f1c5fb9e6b648367e75e9214a186d97a598fb3','watched-places','file:machine:example-mac/dev/site/.git/hooks/pre-commit','content of a watched file','raw/1791100800-000000000/watched-places.txt:7','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(32,'live','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','watched_as','program a startup item runs','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:8','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(33,'live','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','started_by','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:8','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(34,'live','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','located_on','machine:example-mac','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:8','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(35,'live','file:machine:example-mac//Users/example/bin/sync','watched_as','program a startup item runs','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:9','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(36,'live','file:machine:example-mac//Users/example/bin/sync','started_by','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:9','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(37,'live','file:machine:example-mac//Users/example/bin/sync','located_on','machine:example-mac','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:9','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(38,'live','file:machine:example-mac//usr/bin/eslogger','watched_as','program a startup item runs','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:10','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(39,'live','file:machine:example-mac//usr/bin/eslogger','started_by','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:10','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(40,'live','file:machine:example-mac//usr/bin/eslogger','located_on','machine:example-mac','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791100800-000000000/watched-places.txt:10','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(41,'live','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','has_content','not there','watched-places','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','content of a watched file','raw/1791100800-000000000/watched-places.txt:8','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(42,'live','file:machine:example-mac//Users/example/bin/sync','has_content','not there','watched-places','file:machine:example-mac//Users/example/bin/sync','content of a watched file','raw/1791100800-000000000/watched-places.txt:9','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(43,'live','file:machine:example-mac//usr/bin/eslogger','has_content','not there','watched-places','file:machine:example-mac//usr/bin/eslogger','content of a watched file','raw/1791100800-000000000/watched-places.txt:10','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(44,'live','checkout:machine:example-mac/dev/site','holds_autorun_point','.git/hooks','watched-places','machine:example-mac','ways a checkout runs code by itself, as present in each','dev/site','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(45,'live','machine:build','known_as','build','ssh-config','machine:example-mac','ssh configuration','raw/1791100800-000000000/ssh-config.txt:1','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(46,'live','machine:build','known_as','build-box.example.org','ssh-config','machine:example-mac','ssh configuration','raw/1791100800-000000000/ssh-config.txt:2','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(47,'live','machine:old-web','known_as','old-web','ssh-config','machine:example-mac','ssh configuration','raw/1791100800-000000000/ssh-config.txt:3','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(48,'live','machine:old-web','known_as','192.0.2.10','ssh-config','machine:example-mac','ssh configuration','raw/1791100800-000000000/ssh-config.txt:4','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(49,'live','machine:build-box.example.org','known_as','build-box.example.org','known-hosts','machine:example-mac','known hosts','raw/1791100800-000000000/known-hosts.txt:1','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(50,'live','machine:192.0.2.10','known_as','192.0.2.10','known-hosts','machine:example-mac','known hosts','raw/1791100800-000000000/known-hosts.txt:2','observed',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(51,'live','machine:192.0.2.10','same_as','machine:old-web','resolver','machine:example-mac','machines under several names','known_as 192.0.2.10','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(52,'live','machine:build','same_as','machine:build-box.example.org','resolver','machine:example-mac','machines under several names','known_as build-box.example.org','declared',1791100800,'1791100800-000000000',NULL,NULL);
INSERT INTO assertion VALUES(55,'live','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','watched_as','autostart item','watched-places','machine:example-mac','launch agents and daemons','raw/1791104400-000000000/watched-places.txt:2','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(56,'live','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','located_on','machine:example-mac','watched-places','machine:example-mac','launch agents and daemons','raw/1791104400-000000000/watched-places.txt:2','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(57,'live','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','has_content','sha256:1c5060d7e2dd8d0065aab05685ae6931602ae72e6d7b96456218bac1c3761e76','watched-places','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','content of a watched file','raw/1791104400-000000000/watched-places.txt:2','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(58,'live','file:machine:example-mac/.zshrc','has_content','sha256:009c9e356ce6a21ad1281f2fb5ed6cd75731b1f16940c7969f5d5c199ba87cca','watched-places','file:machine:example-mac/.zshrc','content of a watched file','raw/1791104400-000000000/watched-places.txt:5','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(59,'live','file:machine:example-mac/dev/site/.vscode/tasks.json','watched_as','task run when the project folder is opened','watched-places','machine:example-mac','editor tasks set to run when a checkout''s folder is opened','raw/1791104400-000000000/watched-places.txt:9','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(60,'live','file:machine:example-mac/dev/site/.vscode/tasks.json','located_on','machine:example-mac','watched-places','machine:example-mac','editor tasks set to run when a checkout''s folder is opened','raw/1791104400-000000000/watched-places.txt:9','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(61,'live','file:machine:example-mac/dev/site/.vscode/tasks.json','has_content','sha256:7e8ce4f40560752a0c50d373287acfb0e5718d766c4f5329ebabd41cafd50cfb','watched-places','file:machine:example-mac/dev/site/.vscode/tasks.json','content of a watched file','raw/1791104400-000000000/watched-places.txt:9','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(65,'live','file:machine:example-mac//Users/example/.local/bin/helper','watched_as','program a startup item runs','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791104400-000000000/watched-places.txt:11','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(66,'live','file:machine:example-mac//Users/example/.local/bin/helper','started_by','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791104400-000000000/watched-places.txt:11','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(67,'live','file:machine:example-mac//Users/example/.local/bin/helper','located_on','machine:example-mac','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','raw/1791104400-000000000/watched-places.txt:11','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(68,'live','file:machine:example-mac//Users/example/.local/bin/helper','has_content','not there','watched-places','file:machine:example-mac//Users/example/.local/bin/helper','content of a watched file','raw/1791104400-000000000/watched-places.txt:11','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(69,'live','checkout:machine:example-mac/dev/site','holds_autorun_point','.vscode/tasks.json','watched-places','machine:example-mac','ways a checkout runs code by itself, as present in each','dev/site','observed',1791104400,'1791104400-000000000',NULL,NULL);
INSERT INTO assertion VALUES(72,'live','checkout:machine:example-mac/dev/site','holds_autorun_point','.git/config','watched-places','machine:example-mac','ways a checkout runs code by itself, as present in each','dev/site','observed',1791363600,'1791363600-000000000',NULL,NULL);
CREATE TABLE coverage (
    id           INTEGER PRIMARY KEY,
    reader       TEXT NOT NULL,
    run_id       TEXT NOT NULL,
    observed_at  INTEGER NOT NULL,
    scope        TEXT NOT NULL REFERENCES entity (id),
    kind         TEXT NOT NULL REFERENCES coverage_kind (name),
    completeness TEXT NOT NULL CHECK (completeness IN ('full', 'partial', 'none')),
    -- Why the reading was not full. On a full reading it is a note: why there was
    -- nothing to read, such as a tool that is not installed.
    reason       TEXT,
    -- Why the reading is incomplete, from a closed set (`Cause`); none on a full reading.
    cause        TEXT CHECK (cause IN ('failed', 'no_reader', 'not_given')),
    CHECK (completeness = 'full' OR reason IS NOT NULL)
);
INSERT INTO coverage VALUES(1,'brew','1791100800-000000000',1791100800,'machine:example-mac','brew packages','full',NULL,NULL);
INSERT INTO coverage VALUES(2,'checkouts','1791100800-000000000',1791100800,'machine:example-mac','folders macOS asks permission for','full',NULL,NULL);
INSERT INTO coverage VALUES(3,'checkouts','1791100800-000000000',1791100800,'machine:example-mac','checkouts under the home folder','full',NULL,NULL);
INSERT INTO coverage VALUES(4,'agent-folders','1791100800-000000000',1791100800,'machine:example-mac','folders macOS asks permission for','full',NULL,NULL);
INSERT INTO coverage VALUES(5,'agent-folders','1791100800-000000000',1791100800,'machine:example-mac','checkouts in agent working folders','full','no sessions of Claude Code or Codex CLI on this machine',NULL);
INSERT INTO coverage VALUES(6,'lockfiles','1791100800-000000000',1791100800,'checkout:machine:example-mac/dev/site','lockfile dependencies','full',NULL,NULL);
INSERT INTO coverage VALUES(7,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','launch agents and daemons','full',NULL,NULL);
INSERT INTO coverage VALUES(8,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(9,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(10,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(11,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','login and logout hooks in the login window''s preferences','full','none of these places is on this machine',NULL);
INSERT INTO coverage VALUES(12,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','shell profiles of zsh and bash','full',NULL,NULL);
INSERT INTO coverage VALUES(13,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac/.zshrc','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(14,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','ssh access files','full',NULL,NULL);
INSERT INTO coverage VALUES(15,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac/.ssh/config','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(16,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac/.ssh/authorized_keys','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(17,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','PAM policies and modules, and authorization plugins','full','none of these places is on this machine',NULL);
INSERT INTO coverage VALUES(18,'watched-places','1791100800-000000000',1791100800,'checkout:machine:example-mac/dev/site','hooks in the checkout''s .git folder','full',NULL,NULL);
INSERT INTO coverage VALUES(19,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac/dev/site/.git/hooks/pre-commit','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(20,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','editor tasks set to run when a checkout''s folder is opened','full','no checkout has an editor task set to run when its folder is opened',NULL);
INSERT INTO coverage VALUES(21,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.vscode/settings.json of each checkout, the part that runs by itself','full','no checkout''s .vscode/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(22,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','*.code-workspace of each checkout, the part that runs by itself','full','no checkout''s *.code-workspace holds any of the keys read',NULL);
INSERT INTO coverage VALUES(23,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.vscode/mcp.json of each checkout, the part that runs by itself','full','no checkout''s .vscode/mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(24,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.claude/settings.json of each checkout, the part that runs by itself','full','no checkout''s .claude/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(25,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.claude/settings.local.json of each checkout, the part that runs by itself','full','no checkout''s .claude/settings.local.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(26,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.mcp.json of each checkout, the part that runs by itself','full','no checkout''s .mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(27,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.cursor/mcp.json of each checkout, the part that runs by itself','full','no checkout''s .cursor/mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(28,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.cursor/hooks.json of each checkout, the part that runs by itself','full','no checkout''s .cursor/hooks.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(29,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.gemini/settings.json of each checkout, the part that runs by itself','full','no checkout''s .gemini/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(30,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','package.json of each checkout, the part that runs by itself','full','no checkout''s package.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(31,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.pnpmfile.cjs, .pnpmfile.mjs of each checkout, the part that runs by itself','full','none of the checkouts checked has .pnpmfile.cjs or .pnpmfile.mjs',NULL);
INSERT INTO coverage VALUES(32,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part that runs by itself','full','none of the checkouts checked has .pre-commit-config.yaml or .pre-commit-config.yml or prek.toml',NULL);
INSERT INTO coverage VALUES(33,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','full','none of the checkouts checked has .husky/_/h or .husky/pre-commit or .husky/pre-merge-commit or .husky/prepare-commit-msg or .husky/commit-msg or .husky/post-commit or .husky/applypatch-msg or .husky/pre-applypatch or .husky/post-applypatch or .husky/pre-rebase or .husky/post-rewrite or .husky/post-checkout or .husky/post-merge or .husky/pre-push or .husky/pre-auto-gc',NULL);
INSERT INTO coverage VALUES(34,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.husky/_/husky.sh of each checkout, the part that runs by itself','full','none of the checkouts checked has .husky/_/husky.sh',NULL);
INSERT INTO coverage VALUES(35,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','full','none of the checkouts checked has lefthook.yml or lefthook.yaml or lefthook.json or lefthook.jsonc or lefthook.toml or .lefthook.yml or .lefthook.yaml or .lefthook.json or .lefthook.jsonc or .lefthook.toml or .config/lefthook.yml or .config/lefthook.yaml or .config/lefthook.json or .config/lefthook.jsonc or .config/lefthook.toml or lefthook-local.yml or lefthook-local.yaml or lefthook-local.json or lefthook-local.jsonc or lefthook-local.toml or .lefthook-local.yml or .lefthook-local.yaml or .lefthook-local.json or .lefthook-local.jsonc or .lefthook-local.toml or .config/lefthook-local.yml or .config/lefthook-local.yaml or .config/lefthook-local.json or .config/lefthook-local.jsonc or .config/lefthook-local.toml',NULL);
INSERT INTO coverage VALUES(36,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','.devcontainer/devcontainer.json, .devcontainer.json of each checkout, the part that runs by itself','full','no checkout''s .devcontainer/devcontainer.json, .devcontainer.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(37,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','~/.claude/settings.json, the part that runs by itself','full','none of the keys read is in ~/.claude/settings.json',NULL);
INSERT INTO coverage VALUES(38,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','~/.claude.json, the part that runs by itself','full','none of the keys read is in ~/.claude.json',NULL);
INSERT INTO coverage VALUES(39,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','~/Library/Application Support/Claude/claude_desktop_config.json, the part that runs by itself','full','none of the keys read is in ~/Library/Application Support/Claude/claude_desktop_config.json',NULL);
INSERT INTO coverage VALUES(40,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','~/.cursor/mcp.json, the part that runs by itself','full','none of the keys read is in ~/.cursor/mcp.json',NULL);
INSERT INTO coverage VALUES(41,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','~/.cursor/hooks.json, the part that runs by itself','full','none of the keys read is in ~/.cursor/hooks.json',NULL);
INSERT INTO coverage VALUES(42,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','~/.gemini/settings.json, the part that runs by itself','full','none of the keys read is in ~/.gemini/settings.json',NULL);
INSERT INTO coverage VALUES(43,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','~/.config/husky/init.sh, ~/.huskyrc, the part that runs by itself','full','there is no ~/.config/husky/init.sh or ~/.huskyrc',NULL);
INSERT INTO coverage VALUES(44,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','~/.vscode/extensions, every folder by name','full','no folder in ~/.vscode/extensions',NULL);
INSERT INTO coverage VALUES(45,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','programs that launch agents, daemons and login hooks run','full','startup programs named and not there: 3; programs are read at each check and not between checks',NULL);
INSERT INTO coverage VALUES(46,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(47,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac//Users/example/bin/sync','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(48,'watched-places','1791100800-000000000',1791100800,'file:machine:example-mac//usr/bin/eslogger','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(49,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','ways a checkout runs code by itself, as present in each','full',NULL,NULL);
INSERT INTO coverage VALUES(50,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','other ways a checkout runs code by itself','full',NULL,NULL);
INSERT INTO coverage VALUES(51,'watched-places','1791100800-000000000',1791100800,'machine:example-mac','other places in the home folder where a tool''s settings run code by itself','full',NULL,NULL);
INSERT INTO coverage VALUES(52,'integrity','1791100800-000000000',1791100800,'machine:example-mac','application bundles in /Applications and ~/Applications','full','none of these places is on this machine; not covered: extended attributes, which no seal covers; a bundle changed and signed again shows only as another signer at the same version; an application that updates itself in place shows as a change of its digest',NULL);
INSERT INTO coverage VALUES(53,'integrity','1791100800-000000000',1791100800,'machine:example-mac','Homebrew kegs','full','none of these places is on this machine; compared by files'' metadata between readings, since Homebrew keeps no record of a keg''s files to verify against; __pycache__ folders are not compared',NULL);
INSERT INTO coverage VALUES(54,'integrity','1791100800-000000000',1791100800,'machine:example-mac','global npm packages','full','none of these places is on this machine; compared by files'' metadata between readings, since npm keeps no record of a global package''s files to verify against; a global folder set in npm''s configuration or by a version manager is not looked for, and a linked package is not read',NULL);
INSERT INTO coverage VALUES(55,'integrity','1791100800-000000000',1791100800,'machine:example-mac','code kept by applications not signed by Apple under ~/Library/Application Support','full','none of these places is on this machine; compared by the metadata of code files between readings, a symbolic link among them unless it leads nowhere or to a socket, a pipe or a device; only a folder named like an application read here that Apple did not sign is looked into, and one an earlier reading held for as long as it is there, so code kept under another name is not compared; caches, web storage, crash reports and logs are not compared',NULL);
INSERT INTO coverage VALUES(56,'integrity','1791100800-000000000',1791100800,'machine:example-mac','software of package managers this version does not read','full',NULL,NULL);
INSERT INTO coverage VALUES(57,'indicators','1791100800-000000000',1791100800,'machine:example-mac','indicator list given as a file','full','3 entries',NULL);
INSERT INTO coverage VALUES(58,'indicators','1791100800-000000000',1791100800,'machine:example-mac','indicators matched against watched files and texts read in checkouts','full',NULL,NULL);
INSERT INTO coverage VALUES(59,'indicators','1791100800-000000000',1791100800,'machine:example-mac','indicators against what this build does not match them with','none','not matched: email-addr:value; domain-name:value against connections','no_reader');
INSERT INTO coverage VALUES(62,'ssh-config','1791100800-000000000',1791100800,'machine:example-mac','ssh configuration','full',NULL,NULL);
INSERT INTO coverage VALUES(63,'known-hosts','1791100800-000000000',1791100800,'machine:example-mac','known hosts','full',NULL,NULL);
INSERT INTO coverage VALUES(64,'tailnet','1791100800-000000000',1791100800,'machine:example-mac','tailnet peers','full','Tailscale is not installed on this machine',NULL);
INSERT INTO coverage VALUES(65,'resolver','1791100800-000000000',1791100800,'machine:example-mac','machines under several names','full',NULL,NULL);
INSERT INTO coverage VALUES(66,'brew','1791104400-000000000',1791104400,'machine:example-mac','brew packages','full',NULL,NULL);
INSERT INTO coverage VALUES(67,'checkouts','1791104400-000000000',1791104400,'machine:example-mac','folders macOS asks permission for','full',NULL,NULL);
INSERT INTO coverage VALUES(68,'checkouts','1791104400-000000000',1791104400,'machine:example-mac','checkouts under the home folder','full',NULL,NULL);
INSERT INTO coverage VALUES(69,'agent-folders','1791104400-000000000',1791104400,'machine:example-mac','folders macOS asks permission for','full',NULL,NULL);
INSERT INTO coverage VALUES(70,'agent-folders','1791104400-000000000',1791104400,'machine:example-mac','checkouts in agent working folders','full','no sessions of Claude Code or Codex CLI on this machine',NULL);
INSERT INTO coverage VALUES(71,'lockfiles','1791104400-000000000',1791104400,'checkout:machine:example-mac/dev/site','lockfile dependencies','full',NULL,NULL);
INSERT INTO coverage VALUES(72,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','launch agents and daemons','full',NULL,NULL);
INSERT INTO coverage VALUES(73,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(74,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(75,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(76,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(77,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','login and logout hooks in the login window''s preferences','full','none of these places is on this machine',NULL);
INSERT INTO coverage VALUES(78,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','shell profiles of zsh and bash','full',NULL,NULL);
INSERT INTO coverage VALUES(79,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac/.zshrc','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(80,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','ssh access files','full',NULL,NULL);
INSERT INTO coverage VALUES(81,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac/.ssh/config','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(82,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac/.ssh/authorized_keys','content of a watched file','none','Permission denied (os error 13)','failed');
INSERT INTO coverage VALUES(83,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','PAM policies and modules, and authorization plugins','full','none of these places is on this machine',NULL);
INSERT INTO coverage VALUES(84,'watched-places','1791104400-000000000',1791104400,'checkout:machine:example-mac/dev/site','hooks in the checkout''s .git folder','full',NULL,NULL);
INSERT INTO coverage VALUES(85,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac/dev/site/.git/hooks/pre-commit','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(86,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','editor tasks set to run when a checkout''s folder is opened','full',NULL,NULL);
INSERT INTO coverage VALUES(87,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac/dev/site/.vscode/tasks.json','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(88,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.vscode/settings.json of each checkout, the part that runs by itself','full','no checkout''s .vscode/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(89,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','*.code-workspace of each checkout, the part that runs by itself','full','no checkout''s *.code-workspace holds any of the keys read',NULL);
INSERT INTO coverage VALUES(90,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.vscode/mcp.json of each checkout, the part that runs by itself','full','no checkout''s .vscode/mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(91,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.claude/settings.json of each checkout, the part that runs by itself','full','no checkout''s .claude/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(92,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.claude/settings.local.json of each checkout, the part that runs by itself','full','no checkout''s .claude/settings.local.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(93,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.mcp.json of each checkout, the part that runs by itself','full','no checkout''s .mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(94,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.cursor/mcp.json of each checkout, the part that runs by itself','full','no checkout''s .cursor/mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(95,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.cursor/hooks.json of each checkout, the part that runs by itself','full','no checkout''s .cursor/hooks.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(96,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.gemini/settings.json of each checkout, the part that runs by itself','full','no checkout''s .gemini/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(97,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','package.json of each checkout, the part that runs by itself','full','no checkout''s package.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(98,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.pnpmfile.cjs, .pnpmfile.mjs of each checkout, the part that runs by itself','full','none of the checkouts checked has .pnpmfile.cjs or .pnpmfile.mjs',NULL);
INSERT INTO coverage VALUES(99,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part that runs by itself','full','none of the checkouts checked has .pre-commit-config.yaml or .pre-commit-config.yml or prek.toml',NULL);
INSERT INTO coverage VALUES(100,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','full','none of the checkouts checked has .husky/_/h or .husky/pre-commit or .husky/pre-merge-commit or .husky/prepare-commit-msg or .husky/commit-msg or .husky/post-commit or .husky/applypatch-msg or .husky/pre-applypatch or .husky/post-applypatch or .husky/pre-rebase or .husky/post-rewrite or .husky/post-checkout or .husky/post-merge or .husky/pre-push or .husky/pre-auto-gc',NULL);
INSERT INTO coverage VALUES(101,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.husky/_/husky.sh of each checkout, the part that runs by itself','full','none of the checkouts checked has .husky/_/husky.sh',NULL);
INSERT INTO coverage VALUES(102,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','full','none of the checkouts checked has lefthook.yml or lefthook.yaml or lefthook.json or lefthook.jsonc or lefthook.toml or .lefthook.yml or .lefthook.yaml or .lefthook.json or .lefthook.jsonc or .lefthook.toml or .config/lefthook.yml or .config/lefthook.yaml or .config/lefthook.json or .config/lefthook.jsonc or .config/lefthook.toml or lefthook-local.yml or lefthook-local.yaml or lefthook-local.json or lefthook-local.jsonc or lefthook-local.toml or .lefthook-local.yml or .lefthook-local.yaml or .lefthook-local.json or .lefthook-local.jsonc or .lefthook-local.toml or .config/lefthook-local.yml or .config/lefthook-local.yaml or .config/lefthook-local.json or .config/lefthook-local.jsonc or .config/lefthook-local.toml',NULL);
INSERT INTO coverage VALUES(103,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','.devcontainer/devcontainer.json, .devcontainer.json of each checkout, the part that runs by itself','full','no checkout''s .devcontainer/devcontainer.json, .devcontainer.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(104,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','~/.claude/settings.json, the part that runs by itself','full','none of the keys read is in ~/.claude/settings.json',NULL);
INSERT INTO coverage VALUES(105,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','~/.claude.json, the part that runs by itself','full','none of the keys read is in ~/.claude.json',NULL);
INSERT INTO coverage VALUES(106,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','~/Library/Application Support/Claude/claude_desktop_config.json, the part that runs by itself','full','none of the keys read is in ~/Library/Application Support/Claude/claude_desktop_config.json',NULL);
INSERT INTO coverage VALUES(107,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','~/.cursor/mcp.json, the part that runs by itself','full','none of the keys read is in ~/.cursor/mcp.json',NULL);
INSERT INTO coverage VALUES(108,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','~/.cursor/hooks.json, the part that runs by itself','full','none of the keys read is in ~/.cursor/hooks.json',NULL);
INSERT INTO coverage VALUES(109,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','~/.gemini/settings.json, the part that runs by itself','full','none of the keys read is in ~/.gemini/settings.json',NULL);
INSERT INTO coverage VALUES(110,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','~/.config/husky/init.sh, ~/.huskyrc, the part that runs by itself','full','there is no ~/.config/husky/init.sh or ~/.huskyrc',NULL);
INSERT INTO coverage VALUES(111,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','~/.vscode/extensions, every folder by name','full','no folder in ~/.vscode/extensions',NULL);
INSERT INTO coverage VALUES(112,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','programs that launch agents, daemons and login hooks run','full','startup programs named and not there: 4; programs are read at each check and not between checks',NULL);
INSERT INTO coverage VALUES(113,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(114,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac//Users/example/.local/bin/helper','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(115,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac//Users/example/bin/sync','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(116,'watched-places','1791104400-000000000',1791104400,'file:machine:example-mac//usr/bin/eslogger','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(117,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','ways a checkout runs code by itself, as present in each','full',NULL,NULL);
INSERT INTO coverage VALUES(118,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','other ways a checkout runs code by itself','full',NULL,NULL);
INSERT INTO coverage VALUES(119,'watched-places','1791104400-000000000',1791104400,'machine:example-mac','other places in the home folder where a tool''s settings run code by itself','full',NULL,NULL);
INSERT INTO coverage VALUES(120,'integrity','1791104400-000000000',1791104400,'machine:example-mac','application bundles in /Applications and ~/Applications','full','none of these places is on this machine; not covered: extended attributes, which no seal covers; a bundle changed and signed again shows only as another signer at the same version; an application that updates itself in place shows as a change of its digest',NULL);
INSERT INTO coverage VALUES(121,'integrity','1791104400-000000000',1791104400,'machine:example-mac','Homebrew kegs','full','none of these places is on this machine; compared by files'' metadata between readings, since Homebrew keeps no record of a keg''s files to verify against; __pycache__ folders are not compared',NULL);
INSERT INTO coverage VALUES(122,'integrity','1791104400-000000000',1791104400,'machine:example-mac','global npm packages','full','none of these places is on this machine; compared by files'' metadata between readings, since npm keeps no record of a global package''s files to verify against; a global folder set in npm''s configuration or by a version manager is not looked for, and a linked package is not read',NULL);
INSERT INTO coverage VALUES(123,'integrity','1791104400-000000000',1791104400,'machine:example-mac','code kept by applications not signed by Apple under ~/Library/Application Support','full','none of these places is on this machine; compared by the metadata of code files between readings, a symbolic link among them unless it leads nowhere or to a socket, a pipe or a device; only a folder named like an application read here that Apple did not sign is looked into, and one an earlier reading held for as long as it is there, so code kept under another name is not compared; caches, web storage, crash reports and logs are not compared',NULL);
INSERT INTO coverage VALUES(124,'integrity','1791104400-000000000',1791104400,'machine:example-mac','software of package managers this version does not read','full',NULL,NULL);
INSERT INTO coverage VALUES(125,'indicators','1791104400-000000000',1791104400,'machine:example-mac','indicator list given as a file','full','3 entries',NULL);
INSERT INTO coverage VALUES(126,'indicators','1791104400-000000000',1791104400,'machine:example-mac','indicators matched against watched files and texts read in checkouts','full',NULL,NULL);
INSERT INTO coverage VALUES(127,'indicators','1791104400-000000000',1791104400,'machine:example-mac','indicators against what this build does not match them with','none','not matched: email-addr:value; domain-name:value against connections','no_reader');
INSERT INTO coverage VALUES(130,'ssh-config','1791104400-000000000',1791104400,'machine:example-mac','ssh configuration','full',NULL,NULL);
INSERT INTO coverage VALUES(131,'known-hosts','1791104400-000000000',1791104400,'machine:example-mac','known hosts','full',NULL,NULL);
INSERT INTO coverage VALUES(132,'tailnet','1791104400-000000000',1791104400,'machine:example-mac','tailnet peers','full','Tailscale is not installed on this machine',NULL);
INSERT INTO coverage VALUES(133,'resolver','1791104400-000000000',1791104400,'machine:example-mac','machines under several names','full',NULL,NULL);
INSERT INTO coverage VALUES(136,'processes','sample-1791105960-000000000',1791105960,'machine:example-mac','running programs of this user, sampled','full',NULL,NULL);
INSERT INTO coverage VALUES(137,'processes','sample-1791105960-000000000',1791105960,'machine:example-mac','internet connections of this user''s programs, sampled','full',NULL,NULL);
INSERT INTO coverage VALUES(138,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','launch agents and daemons','full',NULL,NULL);
INSERT INTO coverage VALUES(139,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(140,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(141,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(142,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(143,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','login and logout hooks in the login window''s preferences','full','none of these places is on this machine',NULL);
INSERT INTO coverage VALUES(144,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','shell profiles of zsh and bash','full',NULL,NULL);
INSERT INTO coverage VALUES(145,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac/.zshrc','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(146,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','ssh access files','full',NULL,NULL);
INSERT INTO coverage VALUES(147,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac/.ssh/config','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(148,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac/.ssh/authorized_keys','content of a watched file','none','Permission denied (os error 13)','failed');
INSERT INTO coverage VALUES(149,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','PAM policies and modules, and authorization plugins','full','none of these places is on this machine',NULL);
INSERT INTO coverage VALUES(150,'watched-places','watch-1791106200-000000000',1791106200,'checkout:machine:example-mac/dev/site','hooks in the checkout''s .git folder','full',NULL,NULL);
INSERT INTO coverage VALUES(151,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac/dev/site/.git/hooks/pre-commit','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(152,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','editor tasks set to run when a checkout''s folder is opened','full',NULL,NULL);
INSERT INTO coverage VALUES(153,'watched-places','watch-1791106200-000000000',1791106200,'file:machine:example-mac/dev/site/.vscode/tasks.json','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(154,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.vscode/settings.json of each checkout, the part that runs by itself','full','no checkout''s .vscode/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(155,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','*.code-workspace of each checkout, the part that runs by itself','full','no checkout''s *.code-workspace holds any of the keys read',NULL);
INSERT INTO coverage VALUES(156,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.vscode/mcp.json of each checkout, the part that runs by itself','full','no checkout''s .vscode/mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(157,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.claude/settings.json of each checkout, the part that runs by itself','full','no checkout''s .claude/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(158,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.claude/settings.local.json of each checkout, the part that runs by itself','full','no checkout''s .claude/settings.local.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(159,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.mcp.json of each checkout, the part that runs by itself','full','no checkout''s .mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(160,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.cursor/mcp.json of each checkout, the part that runs by itself','full','no checkout''s .cursor/mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(161,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.cursor/hooks.json of each checkout, the part that runs by itself','full','no checkout''s .cursor/hooks.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(162,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.gemini/settings.json of each checkout, the part that runs by itself','full','no checkout''s .gemini/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(163,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','package.json of each checkout, the part that runs by itself','full','no checkout''s package.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(164,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.pnpmfile.cjs, .pnpmfile.mjs of each checkout, the part that runs by itself','full','none of the checkouts checked has .pnpmfile.cjs or .pnpmfile.mjs',NULL);
INSERT INTO coverage VALUES(165,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part that runs by itself','full','none of the checkouts checked has .pre-commit-config.yaml or .pre-commit-config.yml or prek.toml',NULL);
INSERT INTO coverage VALUES(166,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','full','none of the checkouts checked has .husky/_/h or .husky/pre-commit or .husky/pre-merge-commit or .husky/prepare-commit-msg or .husky/commit-msg or .husky/post-commit or .husky/applypatch-msg or .husky/pre-applypatch or .husky/post-applypatch or .husky/pre-rebase or .husky/post-rewrite or .husky/post-checkout or .husky/post-merge or .husky/pre-push or .husky/pre-auto-gc',NULL);
INSERT INTO coverage VALUES(167,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.husky/_/husky.sh of each checkout, the part that runs by itself','full','none of the checkouts checked has .husky/_/husky.sh',NULL);
INSERT INTO coverage VALUES(168,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','full','none of the checkouts checked has lefthook.yml or lefthook.yaml or lefthook.json or lefthook.jsonc or lefthook.toml or .lefthook.yml or .lefthook.yaml or .lefthook.json or .lefthook.jsonc or .lefthook.toml or .config/lefthook.yml or .config/lefthook.yaml or .config/lefthook.json or .config/lefthook.jsonc or .config/lefthook.toml or lefthook-local.yml or lefthook-local.yaml or lefthook-local.json or lefthook-local.jsonc or lefthook-local.toml or .lefthook-local.yml or .lefthook-local.yaml or .lefthook-local.json or .lefthook-local.jsonc or .lefthook-local.toml or .config/lefthook-local.yml or .config/lefthook-local.yaml or .config/lefthook-local.json or .config/lefthook-local.jsonc or .config/lefthook-local.toml',NULL);
INSERT INTO coverage VALUES(169,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','.devcontainer/devcontainer.json, .devcontainer.json of each checkout, the part that runs by itself','full','no checkout''s .devcontainer/devcontainer.json, .devcontainer.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(170,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','~/.claude/settings.json, the part that runs by itself','full','none of the keys read is in ~/.claude/settings.json',NULL);
INSERT INTO coverage VALUES(171,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','~/.claude.json, the part that runs by itself','full','none of the keys read is in ~/.claude.json',NULL);
INSERT INTO coverage VALUES(172,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','~/Library/Application Support/Claude/claude_desktop_config.json, the part that runs by itself','full','none of the keys read is in ~/Library/Application Support/Claude/claude_desktop_config.json',NULL);
INSERT INTO coverage VALUES(173,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','~/.cursor/mcp.json, the part that runs by itself','full','none of the keys read is in ~/.cursor/mcp.json',NULL);
INSERT INTO coverage VALUES(174,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','~/.cursor/hooks.json, the part that runs by itself','full','none of the keys read is in ~/.cursor/hooks.json',NULL);
INSERT INTO coverage VALUES(175,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','~/.gemini/settings.json, the part that runs by itself','full','none of the keys read is in ~/.gemini/settings.json',NULL);
INSERT INTO coverage VALUES(176,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','~/.config/husky/init.sh, ~/.huskyrc, the part that runs by itself','full','there is no ~/.config/husky/init.sh or ~/.huskyrc',NULL);
INSERT INTO coverage VALUES(177,'watched-places','watch-1791106200-000000000',1791106200,'machine:example-mac','~/.vscode/extensions, every folder by name','full','no folder in ~/.vscode/extensions',NULL);
INSERT INTO coverage VALUES(178,'brew','1791363600-000000000',1791363600,'machine:example-mac','brew packages','full',NULL,NULL);
INSERT INTO coverage VALUES(179,'checkouts','1791363600-000000000',1791363600,'machine:example-mac','folders macOS asks permission for','full',NULL,NULL);
INSERT INTO coverage VALUES(180,'checkouts','1791363600-000000000',1791363600,'machine:example-mac','checkouts under the home folder','full',NULL,NULL);
INSERT INTO coverage VALUES(181,'agent-folders','1791363600-000000000',1791363600,'machine:example-mac','folders macOS asks permission for','full',NULL,NULL);
INSERT INTO coverage VALUES(182,'agent-folders','1791363600-000000000',1791363600,'machine:example-mac','checkouts in agent working folders','full','no sessions of Claude Code or Codex CLI on this machine',NULL);
INSERT INTO coverage VALUES(183,'lockfiles','1791363600-000000000',1791363600,'checkout:machine:example-mac/dev/site','lockfile dependencies','full',NULL,NULL);
INSERT INTO coverage VALUES(184,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','launch agents and daemons','full',NULL,NULL);
INSERT INTO coverage VALUES(185,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(186,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(187,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(188,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(189,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','login and logout hooks in the login window''s preferences','full','none of these places is on this machine',NULL);
INSERT INTO coverage VALUES(190,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','shell profiles of zsh and bash','full',NULL,NULL);
INSERT INTO coverage VALUES(191,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac/.zshrc','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(192,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','ssh access files','full',NULL,NULL);
INSERT INTO coverage VALUES(193,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac/.ssh/config','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(194,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac/.ssh/authorized_keys','content of a watched file','none','Permission denied (os error 13)','failed');
INSERT INTO coverage VALUES(195,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','PAM policies and modules, and authorization plugins','full','none of these places is on this machine',NULL);
INSERT INTO coverage VALUES(196,'watched-places','1791363600-000000000',1791363600,'checkout:machine:example-mac/dev/site','hooks in the checkout''s .git folder','partial','the folder Git''s configuration names for hooks could not be told: core.hooksPath requests an unsupported Git path expansion','failed');
INSERT INTO coverage VALUES(197,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac/dev/site/.git/hooks/pre-commit','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(198,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','editor tasks set to run when a checkout''s folder is opened','full',NULL,NULL);
INSERT INTO coverage VALUES(199,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac/dev/site/.vscode/tasks.json','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(200,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.vscode/settings.json of each checkout, the part that runs by itself','full','no checkout''s .vscode/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(201,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','*.code-workspace of each checkout, the part that runs by itself','full','no checkout''s *.code-workspace holds any of the keys read',NULL);
INSERT INTO coverage VALUES(202,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.vscode/mcp.json of each checkout, the part that runs by itself','full','no checkout''s .vscode/mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(203,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.claude/settings.json of each checkout, the part that runs by itself','full','no checkout''s .claude/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(204,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.claude/settings.local.json of each checkout, the part that runs by itself','full','no checkout''s .claude/settings.local.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(205,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.mcp.json of each checkout, the part that runs by itself','full','no checkout''s .mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(206,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.cursor/mcp.json of each checkout, the part that runs by itself','full','no checkout''s .cursor/mcp.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(207,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.cursor/hooks.json of each checkout, the part that runs by itself','full','no checkout''s .cursor/hooks.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(208,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.gemini/settings.json of each checkout, the part that runs by itself','full','no checkout''s .gemini/settings.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(209,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','package.json of each checkout, the part that runs by itself','full','no checkout''s package.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(210,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.pnpmfile.cjs, .pnpmfile.mjs of each checkout, the part that runs by itself','full','none of the checkouts checked has .pnpmfile.cjs or .pnpmfile.mjs',NULL);
INSERT INTO coverage VALUES(211,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part that runs by itself','full','none of the checkouts checked has .pre-commit-config.yaml or .pre-commit-config.yml or prek.toml',NULL);
INSERT INTO coverage VALUES(212,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','full','none of the checkouts checked has .husky/_/h or .husky/pre-commit or .husky/pre-merge-commit or .husky/prepare-commit-msg or .husky/commit-msg or .husky/post-commit or .husky/applypatch-msg or .husky/pre-applypatch or .husky/post-applypatch or .husky/pre-rebase or .husky/post-rewrite or .husky/post-checkout or .husky/post-merge or .husky/pre-push or .husky/pre-auto-gc',NULL);
INSERT INTO coverage VALUES(213,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.husky/_/husky.sh of each checkout, the part that runs by itself','full','none of the checkouts checked has .husky/_/husky.sh',NULL);
INSERT INTO coverage VALUES(214,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','full','none of the checkouts checked has lefthook.yml or lefthook.yaml or lefthook.json or lefthook.jsonc or lefthook.toml or .lefthook.yml or .lefthook.yaml or .lefthook.json or .lefthook.jsonc or .lefthook.toml or .config/lefthook.yml or .config/lefthook.yaml or .config/lefthook.json or .config/lefthook.jsonc or .config/lefthook.toml or lefthook-local.yml or lefthook-local.yaml or lefthook-local.json or lefthook-local.jsonc or lefthook-local.toml or .lefthook-local.yml or .lefthook-local.yaml or .lefthook-local.json or .lefthook-local.jsonc or .lefthook-local.toml or .config/lefthook-local.yml or .config/lefthook-local.yaml or .config/lefthook-local.json or .config/lefthook-local.jsonc or .config/lefthook-local.toml',NULL);
INSERT INTO coverage VALUES(215,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','.devcontainer/devcontainer.json, .devcontainer.json of each checkout, the part that runs by itself','full','no checkout''s .devcontainer/devcontainer.json, .devcontainer.json holds any of the keys read',NULL);
INSERT INTO coverage VALUES(216,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','~/.claude/settings.json, the part that runs by itself','full','none of the keys read is in ~/.claude/settings.json',NULL);
INSERT INTO coverage VALUES(217,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','~/.claude.json, the part that runs by itself','full','none of the keys read is in ~/.claude.json',NULL);
INSERT INTO coverage VALUES(218,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','~/Library/Application Support/Claude/claude_desktop_config.json, the part that runs by itself','full','none of the keys read is in ~/Library/Application Support/Claude/claude_desktop_config.json',NULL);
INSERT INTO coverage VALUES(219,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','~/.cursor/mcp.json, the part that runs by itself','full','none of the keys read is in ~/.cursor/mcp.json',NULL);
INSERT INTO coverage VALUES(220,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','~/.cursor/hooks.json, the part that runs by itself','full','none of the keys read is in ~/.cursor/hooks.json',NULL);
INSERT INTO coverage VALUES(221,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','~/.gemini/settings.json, the part that runs by itself','full','none of the keys read is in ~/.gemini/settings.json',NULL);
INSERT INTO coverage VALUES(222,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','~/.config/husky/init.sh, ~/.huskyrc, the part that runs by itself','full','there is no ~/.config/husky/init.sh or ~/.huskyrc',NULL);
INSERT INTO coverage VALUES(223,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','~/.vscode/extensions, every folder by name','full','no folder in ~/.vscode/extensions',NULL);
INSERT INTO coverage VALUES(224,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','programs that launch agents, daemons and login hooks run','full','startup programs named and not there: 4; programs are read at each check and not between checks',NULL);
INSERT INTO coverage VALUES(225,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(226,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac//Users/example/.local/bin/helper','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(227,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac//Users/example/bin/sync','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(228,'watched-places','1791363600-000000000',1791363600,'file:machine:example-mac//usr/bin/eslogger','content of a watched file','full',NULL,NULL);
INSERT INTO coverage VALUES(229,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','ways a checkout runs code by itself, as present in each','full',NULL,NULL);
INSERT INTO coverage VALUES(230,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','other ways a checkout runs code by itself','none','not read: .git/config in 1 checkout','no_reader');
INSERT INTO coverage VALUES(231,'watched-places','1791363600-000000000',1791363600,'machine:example-mac','other places in the home folder where a tool''s settings run code by itself','full',NULL,NULL);
INSERT INTO coverage VALUES(232,'integrity','1791363600-000000000',1791363600,'machine:example-mac','application bundles in /Applications and ~/Applications','full','none of these places is on this machine; not covered: extended attributes, which no seal covers; a bundle changed and signed again shows only as another signer at the same version; an application that updates itself in place shows as a change of its digest',NULL);
INSERT INTO coverage VALUES(233,'integrity','1791363600-000000000',1791363600,'machine:example-mac','Homebrew kegs','full','none of these places is on this machine; compared by files'' metadata between readings, since Homebrew keeps no record of a keg''s files to verify against; __pycache__ folders are not compared',NULL);
INSERT INTO coverage VALUES(234,'integrity','1791363600-000000000',1791363600,'machine:example-mac','global npm packages','full','none of these places is on this machine; compared by files'' metadata between readings, since npm keeps no record of a global package''s files to verify against; a global folder set in npm''s configuration or by a version manager is not looked for, and a linked package is not read',NULL);
INSERT INTO coverage VALUES(235,'integrity','1791363600-000000000',1791363600,'machine:example-mac','code kept by applications not signed by Apple under ~/Library/Application Support','full','none of these places is on this machine; compared by the metadata of code files between readings, a symbolic link among them unless it leads nowhere or to a socket, a pipe or a device; only a folder named like an application read here that Apple did not sign is looked into, and one an earlier reading held for as long as it is there, so code kept under another name is not compared; caches, web storage, crash reports and logs are not compared',NULL);
INSERT INTO coverage VALUES(236,'integrity','1791363600-000000000',1791363600,'machine:example-mac','software of package managers this version does not read','full',NULL,NULL);
INSERT INTO coverage VALUES(237,'indicators','1791363600-000000000',1791363600,'machine:example-mac','indicator list given as a file','full','3 entries',NULL);
INSERT INTO coverage VALUES(238,'indicators','1791363600-000000000',1791363600,'machine:example-mac','indicators matched against watched files and texts read in checkouts','full',NULL,NULL);
INSERT INTO coverage VALUES(239,'indicators','1791363600-000000000',1791363600,'machine:example-mac','indicators against what this build does not match them with','none','not matched: email-addr:value; domain-name:value against connections','no_reader');
INSERT INTO coverage VALUES(240,'events','1791363600-000000000',1791363600,'machine:example-mac','program starts on this Mac, from Apple''s eslogger','partial','over the last day, times eslogger started again, each a loss of unknown size: 1','not_given');
INSERT INTO coverage VALUES(241,'events','1791363600-000000000',1791363600,'machine:example-mac','file events on this Mac, from Apple''s eslogger','full',NULL,NULL);
INSERT INTO coverage VALUES(242,'ssh-config','1791363600-000000000',1791363600,'machine:example-mac','ssh configuration','full',NULL,NULL);
INSERT INTO coverage VALUES(243,'known-hosts','1791363600-000000000',1791363600,'machine:example-mac','known hosts','full',NULL,NULL);
INSERT INTO coverage VALUES(244,'tailnet','1791363600-000000000',1791363600,'machine:example-mac','tailnet peers','full','Tailscale is not installed on this machine',NULL);
INSERT INTO coverage VALUES(245,'resolver','1791363600-000000000',1791363600,'machine:example-mac','machines under several names','full',NULL,NULL);
CREATE TABLE coverage_lack (
    coverage INTEGER NOT NULL REFERENCES coverage (id),
    what     TEXT NOT NULL,
    name     TEXT  -- as the source gives it, where it names one
);
INSERT INTO coverage_lack VALUES(59,'indicator kind with no matcher','email-addr:value');
INSERT INTO coverage_lack VALUES(59,'place indicators are not matched against','domain-name:value against connections');
INSERT INTO coverage_lack VALUES(127,'indicator kind with no matcher','email-addr:value');
INSERT INTO coverage_lack VALUES(127,'place indicators are not matched against','domain-name:value against connections');
INSERT INTO coverage_lack VALUES(230,'way a project runs code by itself','.git/config');
INSERT INTO coverage_lack VALUES(239,'indicator kind with no matcher','email-addr:value');
INSERT INTO coverage_lack VALUES(239,'place indicators are not matched against','domain-name:value against connections');
CREATE TABLE unread_how (
    name TEXT PRIMARY KEY
);
INSERT INTO unread_how VALUES('unreadable');
INSERT INTO unread_how VALUES('unparsed');
INSERT INTO unread_how VALUES('unlisted');
INSERT INTO unread_how VALUES('kept');
INSERT INTO unread_how VALUES('same_name');
INSERT INTO unread_how VALUES('past_limit');
INSERT INTO unread_how VALUES('guarded');
INSERT INTO unread_how VALUES('untold');
INSERT INTO unread_how VALUES('no_reader');
INSERT INTO unread_how VALUES('source');
INSERT INTO unread_how VALUES('looked_for');
INSERT INTO unread_how VALUES('only_given');
CREATE TABLE coverage_unread (
    coverage INTEGER NOT NULL REFERENCES coverage (id) ON DELETE CASCADE,
    path     TEXT,                      -- the unit as the reading's ids name it; NULL: no unit
    part     TEXT NOT NULL DEFAULT '',  -- a part of the file, such as an entry's key
    cause    TEXT NOT NULL CHECK (cause IN ('failed', 'no_reader', 'not_given')),
    how      TEXT NOT NULL REFERENCES unread_how (name),
    errno    INTEGER,                   -- the system's error number, when it gave one
    said     TEXT,                      -- what the source said, cut, in the store's form
    CHECK (path IS NOT NULL OR part = '')
);
INSERT INTO coverage_unread VALUES(59,NULL,'','no_reader','no_reader',NULL,NULL);
INSERT INTO coverage_unread VALUES(82,NULL,'','failed','source',13,NULL);
INSERT INTO coverage_unread VALUES(127,NULL,'','no_reader','no_reader',NULL,NULL);
INSERT INTO coverage_unread VALUES(148,NULL,'','failed','source',13,NULL);
INSERT INTO coverage_unread VALUES(194,NULL,'','failed','source',13,NULL);
INSERT INTO coverage_unread VALUES(196,'dev/site/.git/config','core.hooksPath','failed','source',NULL,NULL);
INSERT INTO coverage_unread VALUES(230,NULL,'','no_reader','no_reader',NULL,NULL);
INSERT INTO coverage_unread VALUES(239,NULL,'','no_reader','no_reader',NULL,NULL);
INSERT INTO coverage_unread VALUES(240,NULL,'','not_given','source',NULL,NULL);
CREATE TABLE raw_input (
    reader TEXT NOT NULL,
    input  TEXT NOT NULL,
    path   TEXT NOT NULL,  -- relative to the store's folder
    run_id TEXT NOT NULL,
    PRIMARY KEY (reader, input)
);
INSERT INTO raw_input VALUES('brew','brew.jsonl','raw/1791100800-000000000/brew.jsonl','1791100800-000000000');
INSERT INTO raw_input VALUES('checkouts','checkouts.txt','raw/1791100800-000000000/checkouts.txt','1791100800-000000000');
INSERT INTO raw_input VALUES('agent-folders','agent-folders.txt','raw/1791100800-000000000/agent-folders.txt','1791100800-000000000');
INSERT INTO raw_input VALUES('integrity','integrity.txt','raw/1791100800-000000000/integrity.txt','1791100800-000000000');
INSERT INTO raw_input VALUES('indicators','indicators.json','raw/1791100800-000000000/indicators.json','1791100800-000000000');
INSERT INTO raw_input VALUES('ssh-config','ssh-config.txt','raw/1791100800-000000000/ssh-config.txt','1791100800-000000000');
INSERT INTO raw_input VALUES('known-hosts','known-hosts.txt','raw/1791100800-000000000/known-hosts.txt','1791100800-000000000');
INSERT INTO raw_input VALUES('cisa-kev','cisa-kev.json','raw/1791100800-000000000/cisa-kev.json','1791100800-000000000');
INSERT INTO raw_input VALUES('watched-places','watched-places.txt','raw/1791363600-000000000/watched-places.txt','1791363600-000000000');
CREATE TABLE journal_entry (
    name TEXT PRIMARY KEY
);
INSERT INTO journal_entry VALUES('run_started');
INSERT INTO journal_entry VALUES('added');
INSERT INTO journal_entry VALUES('changed');
INSERT INTO journal_entry VALUES('removed');
INSERT INTO journal_entry VALUES('report');
INSERT INTO journal_entry VALUES('run_finished');
INSERT INTO journal_entry VALUES('run_narrowed');
INSERT INTO journal_entry VALUES('owner_said');
INSERT INTO journal_entry VALUES('owner_withdrew');
INSERT INTO journal_entry VALUES('threat_added');
INSERT INTO journal_entry VALUES('threat_gone');
INSERT INTO journal_entry VALUES('threats_first_read');
INSERT INTO journal_entry VALUES('finding_raised');
INSERT INTO journal_entry VALUES('finding_reopened');
INSERT INTO journal_entry VALUES('finding_cleared');
INSERT INTO journal_entry VALUES('finding_expected');
INSERT INTO journal_entry VALUES('finding_seen');
INSERT INTO journal_entry VALUES('sampled');
INSERT INTO journal_entry VALUES('advisories_read');
INSERT INTO journal_entry VALUES('matched');
INSERT INTO journal_entry VALUES('same_as_sibling');
INSERT INTO journal_entry VALUES('place_first_read');
INSERT INTO journal_entry VALUES('not_read');
INSERT INTO journal_entry VALUES('retired');
INSERT INTO journal_entry VALUES('verdict');
INSERT INTO journal_entry VALUES('turned_on');
INSERT INTO journal_entry VALUES('turned_off');
INSERT INTO journal_entry VALUES('migrated');
CREATE TABLE journal (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    at        INTEGER NOT NULL,
    run_id    TEXT NOT NULL,
    entry     TEXT NOT NULL REFERENCES journal_entry (name),
    reader    TEXT,
    scope     TEXT,
    kind      TEXT,
    subject   TEXT,
    predicate TEXT,
    old_value TEXT,
    new_value TEXT,
    text      TEXT
);
INSERT INTO journal VALUES(1,1791100800,'1791100800-000000000','run_started',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'');
INSERT INTO journal VALUES(2,1791100800,'1791100800-000000000','added','brew','machine:example-mac','brew packages','component:machine:example-mac/brew/example/tools/sync','has_version',NULL,'2.0.3',NULL);
INSERT INTO journal VALUES(3,1791100800,'1791100800-000000000','added','brew','machine:example-mac','brew packages','component:machine:example-mac/brew/example/tools/sync','part_of',NULL,'machine:example-mac',NULL);
INSERT INTO journal VALUES(4,1791100800,'1791100800-000000000','added','brew','machine:example-mac','brew packages','component:machine:example-mac/brew/jq','has_version',NULL,'1.7.1',NULL);
INSERT INTO journal VALUES(5,1791100800,'1791100800-000000000','added','brew','machine:example-mac','brew packages','component:machine:example-mac/brew/jq','part_of',NULL,'machine:example-mac',NULL);
INSERT INTO journal VALUES(6,1791100800,'1791100800-000000000','added','checkouts','machine:example-mac','checkouts under the home folder','checkout:machine:example-mac/dev/site','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(7,1791100800,'1791100800-000000000','added','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','checkout:machine:example-mac/dev/site','has_lockfile',NULL,'package-lock.json',NULL);
INSERT INTO journal VALUES(8,1791100800,'1791100800-000000000','added','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','component:checkout:machine:example-mac/dev/site/npm/ansi-regex (unrecorded index)','has_version',NULL,'6.2.2',NULL);
INSERT INTO journal VALUES(9,1791100800,'1791100800-000000000','added','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','component:checkout:machine:example-mac/dev/site/npm/ansi-regex (unrecorded index)','part_of',NULL,'checkout:machine:example-mac/dev/site',NULL);
INSERT INTO journal VALUES(10,1791100800,'1791100800-000000000','added','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','component:checkout:machine:example-mac/dev/site/npm/left-pad (unrecorded index)','has_version',NULL,'1.3.0',NULL);
INSERT INTO journal VALUES(11,1791100800,'1791100800-000000000','added','lockfiles','checkout:machine:example-mac/dev/site','lockfile dependencies','component:checkout:machine:example-mac/dev/site/npm/left-pad (unrecorded index)','part_of',NULL,'checkout:machine:example-mac/dev/site',NULL);
INSERT INTO journal VALUES(12,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','launch agents and daemons','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(13,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','launch agents and daemons','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','watched_as',NULL,'autostart item','first reading of its place');
INSERT INTO journal VALUES(14,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','launch agents and daemons','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(15,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','launch agents and daemons','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','watched_as',NULL,'autostart item','first reading of its place');
INSERT INTO journal VALUES(16,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','launch agents and daemons','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(17,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','launch agents and daemons','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','watched_as',NULL,'autostart item','first reading of its place');
INSERT INTO journal VALUES(18,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','content of a watched file','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','has_content',NULL,'sha256:292dbd8f82c739b0367042d3852b329d73883e7f5c24091c0bed197c7ac113b3','first reading of its place');
INSERT INTO journal VALUES(19,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','content of a watched file','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','has_content',NULL,'sha256:83bfa6b2703024e5fa50594a22bdd7c942b9b951933e3e2fa3fdcb33bfdeb3b5','first reading of its place');
INSERT INTO journal VALUES(20,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','content of a watched file','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','has_content',NULL,'sha256:853424d78c654b919939d578e67112d9252566f5c63208730509e9b323e9e280','first reading of its place');
INSERT INTO journal VALUES(21,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','shell profiles of zsh and bash','file:machine:example-mac/.zshrc','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(22,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','shell profiles of zsh and bash','file:machine:example-mac/.zshrc','watched_as',NULL,'shell profile','first reading of its place');
INSERT INTO journal VALUES(23,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac/.zshrc','content of a watched file','file:machine:example-mac/.zshrc','has_content',NULL,'sha256:291018811bf2732d5ba546e269ba163a0bca78d255dedffcc1c34cf9cff0c306','first reading of its place');
INSERT INTO journal VALUES(24,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','ssh access files','file:machine:example-mac/.ssh/authorized_keys','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(25,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','ssh access files','file:machine:example-mac/.ssh/authorized_keys','watched_as',NULL,'ssh access file','first reading of its place');
INSERT INTO journal VALUES(26,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','ssh access files','file:machine:example-mac/.ssh/config','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(27,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','ssh access files','file:machine:example-mac/.ssh/config','watched_as',NULL,'ssh access file','first reading of its place');
INSERT INTO journal VALUES(28,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac/.ssh/config','content of a watched file','file:machine:example-mac/.ssh/config','has_content',NULL,'sha256:927ac2878a1a57fcf421ee67bcbbad25266acc385a887a8f9449bbf1187be947','first reading of its place');
INSERT INTO journal VALUES(29,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac/.ssh/authorized_keys','content of a watched file','file:machine:example-mac/.ssh/authorized_keys','has_content',NULL,'sha256:90835fbf25ace9f61c73407b242f609924065240888fa47a742b42d040306b5b','first reading of its place');
INSERT INTO journal VALUES(30,1791100800,'1791100800-000000000','added','watched-places','checkout:machine:example-mac/dev/site','hooks in the checkout''s .git folder','file:machine:example-mac/dev/site/.git/hooks/pre-commit','located_on',NULL,'checkout:machine:example-mac/dev/site','first reading of its place');
INSERT INTO journal VALUES(31,1791100800,'1791100800-000000000','added','watched-places','checkout:machine:example-mac/dev/site','hooks in the checkout''s .git folder','file:machine:example-mac/dev/site/.git/hooks/pre-commit','watched_as',NULL,'git hook','first reading of its place');
INSERT INTO journal VALUES(32,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac/dev/site/.git/hooks/pre-commit','content of a watched file','file:machine:example-mac/dev/site/.git/hooks/pre-commit','has_content',NULL,'sha256:8035ac436714fa3fd268585860f1c5fb9e6b648367e75e9214a186d97a598fb3','first reading of its place');
INSERT INTO journal VALUES(33,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(34,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','started_by',NULL,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','first reading of its place');
INSERT INTO journal VALUES(35,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','watched_as',NULL,'program a startup item runs','first reading of its place');
INSERT INTO journal VALUES(36,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Users/example/bin/sync','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(37,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Users/example/bin/sync','started_by',NULL,'file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','first reading of its place');
INSERT INTO journal VALUES(38,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Users/example/bin/sync','watched_as',NULL,'program a startup item runs','first reading of its place');
INSERT INTO journal VALUES(39,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//usr/bin/eslogger','located_on',NULL,'machine:example-mac','first reading of its place');
INSERT INTO journal VALUES(40,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//usr/bin/eslogger','started_by',NULL,'file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','first reading of its place');
INSERT INTO journal VALUES(41,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//usr/bin/eslogger','watched_as',NULL,'program a startup item runs','first reading of its place');
INSERT INTO journal VALUES(42,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','content of a watched file','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','has_content',NULL,'not there','first reading of its place');
INSERT INTO journal VALUES(43,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac//Users/example/bin/sync','content of a watched file','file:machine:example-mac//Users/example/bin/sync','has_content',NULL,'not there','first reading of its place');
INSERT INTO journal VALUES(44,1791100800,'1791100800-000000000','added','watched-places','file:machine:example-mac//usr/bin/eslogger','content of a watched file','file:machine:example-mac//usr/bin/eslogger','has_content',NULL,'not there','first reading of its place');
INSERT INTO journal VALUES(45,1791100800,'1791100800-000000000','added','watched-places','machine:example-mac','ways a checkout runs code by itself, as present in each','checkout:machine:example-mac/dev/site','holds_autorun_point',NULL,'.git/hooks','first reading of its place');
INSERT INTO journal VALUES(46,1791100800,'1791100800-000000000','added','ssh-config','machine:example-mac','ssh configuration','machine:build','known_as',NULL,'build, build-box.example.org',NULL);
INSERT INTO journal VALUES(47,1791100800,'1791100800-000000000','added','ssh-config','machine:example-mac','ssh configuration','machine:old-web','known_as',NULL,'192.0.2.10, old-web',NULL);
INSERT INTO journal VALUES(48,1791100800,'1791100800-000000000','added','known-hosts','machine:example-mac','known hosts','machine:192.0.2.10','known_as',NULL,'192.0.2.10',NULL);
INSERT INTO journal VALUES(49,1791100800,'1791100800-000000000','added','known-hosts','machine:example-mac','known hosts','machine:build-box.example.org','known_as',NULL,'build-box.example.org',NULL);
INSERT INTO journal VALUES(50,1791100800,'1791100800-000000000','added','resolver','machine:example-mac','machines under several names','machine:192.0.2.10','same_as',NULL,'machine:old-web',NULL);
INSERT INTO journal VALUES(51,1791100800,'1791100800-000000000','added','resolver','machine:example-mac','machines under several names','machine:build','same_as',NULL,'machine:build-box.example.org',NULL);
INSERT INTO journal VALUES(52,1791100800,'1791100800-000000000','threats_first_read','cisa-kev',NULL,NULL,NULL,NULL,NULL,'1',NULL);
INSERT INTO journal VALUES(53,1791100800,'1791100800-000000000','report',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'8 readers, 1 checkout, 4 components. 2 servers known, 2 offered for the sweep, 0 read. 1 reading read nothing. First run. Watched places: 10 files, first reading, kept as the baseline. Installed software: 0 application bundles, 0 Homebrew kegs, 0 global npm packages, first reading, kept as the baseline. CISA catalogue: 1 exploited vulnerability, first reading, kept as the baseline; not compared with anything in this estate, so whether any of them affects it is unknown. Vulnerability data from OSV: crates.io not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; npm not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; PyPI not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; no project''s packages could be compared in full; for 2 packages whether a known vulnerability affects them cannot be told. Nothing needs a look. Limits of this version: files this version does not understand yet, ways a project runs code by itself that are not read, places in the home folder where a tool''s settings run code by itself that are not read, packages whose known vulnerabilities cannot be told, places where code can be set to run by itself not checked on this version of macOS, places where something can be set to start by itself that are not read, scripts that a file which starts by itself runs in turn, vulnerabilities not yet compared with installed software and servers, software of other package managers, and tools installed at other places. No server files: /Users/example/no-such-input is not a folder.');
INSERT INTO journal VALUES(54,1791100840,'1791100800-000000000','run_finished',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'');
INSERT INTO journal VALUES(55,1791104400,'1791104400-000000000','run_started',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'');
INSERT INTO journal VALUES(56,1791104400,'1791104400-000000000','added','watched-places','machine:example-mac','launch agents and daemons','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','located_on',NULL,'machine:example-mac',NULL);
INSERT INTO journal VALUES(57,1791104400,'1791104400-000000000','added','watched-places','machine:example-mac','launch agents and daemons','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','watched_as',NULL,'autostart item',NULL);
INSERT INTO journal VALUES(58,1791104400,'1791104400-000000000','added','watched-places','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','content of a watched file','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','has_content',NULL,'sha256:1c5060d7e2dd8d0065aab05685ae6931602ae72e6d7b96456218bac1c3761e76',NULL);
INSERT INTO journal VALUES(59,1791104400,'1791104400-000000000','changed','watched-places','file:machine:example-mac/.zshrc','content of a watched file','file:machine:example-mac/.zshrc','has_content','sha256:291018811bf2732d5ba546e269ba163a0bca78d255dedffcc1c34cf9cff0c306','sha256:009c9e356ce6a21ad1281f2fb5ed6cd75731b1f16940c7969f5d5c199ba87cca',NULL);
INSERT INTO journal VALUES(60,1791104400,'1791104400-000000000','not_read','watched-places','file:machine:example-mac/.ssh/authorized_keys','content of a watched file','file:machine:example-mac/.ssh/authorized_keys',NULL,NULL,'Permission denied (os error 13)',NULL);
INSERT INTO journal VALUES(61,1791104400,'1791104400-000000000','added','watched-places','machine:example-mac','editor tasks set to run when a checkout''s folder is opened','file:machine:example-mac/dev/site/.vscode/tasks.json','located_on',NULL,'machine:example-mac',NULL);
INSERT INTO journal VALUES(62,1791104400,'1791104400-000000000','added','watched-places','machine:example-mac','editor tasks set to run when a checkout''s folder is opened','file:machine:example-mac/dev/site/.vscode/tasks.json','watched_as',NULL,'task run when the project folder is opened',NULL);
INSERT INTO journal VALUES(63,1791104400,'1791104400-000000000','added','watched-places','file:machine:example-mac/dev/site/.vscode/tasks.json','content of a watched file','file:machine:example-mac/dev/site/.vscode/tasks.json','has_content',NULL,'sha256:7e8ce4f40560752a0c50d373287acfb0e5718d766c4f5329ebabd41cafd50cfb',NULL);
INSERT INTO journal VALUES(64,1791104400,'1791104400-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Users/example/.local/bin/helper','located_on',NULL,'machine:example-mac',NULL);
INSERT INTO journal VALUES(65,1791104400,'1791104400-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Users/example/.local/bin/helper','started_by',NULL,'file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist',NULL);
INSERT INTO journal VALUES(66,1791104400,'1791104400-000000000','added','watched-places','machine:example-mac','programs that launch agents, daemons and login hooks run','file:machine:example-mac//Users/example/.local/bin/helper','watched_as',NULL,'program a startup item runs',NULL);
INSERT INTO journal VALUES(67,1791104400,'1791104400-000000000','added','watched-places','file:machine:example-mac//Users/example/.local/bin/helper','content of a watched file','file:machine:example-mac//Users/example/.local/bin/helper','has_content',NULL,'not there',NULL);
INSERT INTO journal VALUES(68,1791104400,'1791104400-000000000','finding_raised',NULL,'file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','watched.autostart','fa1bcf6e6cb',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(69,1791104400,'1791104400-000000000','finding_raised',NULL,'file:machine:example-mac/.zshrc','watched.shell-profile','fbb00986139',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(70,1791104400,'1791104400-000000000','finding_raised',NULL,'file:machine:example-mac/.ssh/authorized_keys','watched.ssh-access','fb65c1bb64a',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(71,1791104400,'1791104400-000000000','finding_raised',NULL,'file:machine:example-mac/dev/site/.vscode/tasks.json','autorun.folder-open','fd6c15267f4',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(72,1791104400,'1791104400-000000000','changed','watched-places','machine:example-mac','ways a checkout runs code by itself, as present in each','checkout:machine:example-mac/dev/site','holds_autorun_point','.git/hooks','.git/hooks, .vscode/tasks.json',NULL);
INSERT INTO journal VALUES(73,1791104400,'1791104400-000000000','finding_raised',NULL,'machine:example-mac','elastic:afdca1e0-0f8a-4fcf-9e1e-95e09791e3cd','f9e64f966a2',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(74,1791104400,'1791104400-000000000','matched','events','machine:example-mac','elastic:afdca1e0-0f8a-4fcf-9e1e-95e09791e3cd','machine:example-mac',NULL,NULL,NULL,'{"matches":1,"rule_id":"afdca1e0-0f8a-4fcf-9e1e-95e09791e3cd"}');
INSERT INTO journal VALUES(75,1791104400,'1791104400-000000000','finding_raised',NULL,'machine:example-mac','elastic:e3f5a566-df31-40cc-987c-24bc4bb94ba5','f1eff102f0f',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(76,1791104400,'1791104400-000000000','matched','events','machine:example-mac','elastic:e3f5a566-df31-40cc-987c-24bc4bb94ba5','machine:example-mac',NULL,NULL,NULL,'{"matches":1,"rule_id":"e3f5a566-df31-40cc-987c-24bc4bb94ba5"}');
INSERT INTO journal VALUES(77,1791104400,'1791104400-000000000','report',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'8 readers, 1 checkout, 4 components. 2 servers known, 2 offered for the sweep, 0 read. 2 readings read nothing. Since last run: +3 added, 2 changed, 0 removed; changes unknown where nothing was read. Watched places: 13 files, 3 new, 1 changed, 0 gone since the last reading; not read in full: the content of 1 file. Installed software: 0 application bundles, 0 Homebrew kegs, 0 global npm packages, 0 changed while the version stayed, since the last reading. CISA catalogue: 1 exploited vulnerability, 0 new since the last reading; not compared with anything in this estate, so whether any of them affects it is unknown. Vulnerability data from OSV: crates.io not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; npm not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; PyPI not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; no project''s packages could be compared in full; for 2 packages whether a known vulnerability affects them cannot be told. 6 things need a look, 6 new in this run. You can fix: files their permissions keep closed. Limits of this version: files this version does not understand yet, ways a project runs code by itself that are not read, places in the home folder where a tool''s settings run code by itself that are not read, list of known vulnerabilities not current, packages whose known vulnerabilities cannot be told, places where code can be set to run by itself not checked on this version of macOS, places where something can be set to start by itself that are not read, scripts that a file which starts by itself runs in turn, vulnerabilities not yet compared with installed software and servers, software of other package managers, and tools installed at other places. No server files: /Users/example/no-such-input is not a folder.');
INSERT INTO journal VALUES(78,1791104440,'1791104400-000000000','run_finished',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'');
INSERT INTO journal VALUES(79,1791105000,'owner-1791105000-000000000','finding_seen',NULL,'file:machine:example-mac/.zshrc','watched.shell-profile','fbb00986139',NULL,NULL,NULL,'{"reason":"invented: the person added the line","via":"app"}');
INSERT INTO journal VALUES(80,1791105060,'owner-1791105060-000000000','finding_expected',NULL,'machine:example-mac','elastic:e3f5a566-df31-40cc-987c-24bc4bb94ba5','f1eff102f0f',NULL,NULL,NULL,'{"reason":"invented: the person''s own backup tool writes it, agreed in the conversation","until":1791191460,"via":"agent"}');
INSERT INTO journal VALUES(81,1791105300,'verdict-1791105300-000000000','verdict',NULL,NULL,NULL,'fa1bcf6e6cb',NULL,NULL,'suspicious','{"case":"case-11","confidence":"low","event_gone":false,"named":"fa1bcf6e6cb","position":null,"reason":"invented: the helper is not one the person knows","rule":null,"severity":"medium","verdict_id":"invented-verdict-1"}');
INSERT INTO journal VALUES(82,1791105300,'verdict-1791105300-000000000','finding_raised',NULL,'file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','verdict.suspicious:watched.autostart','f12f08cf095',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(83,1791105320,'verdict-1791105320-000000000','verdict',NULL,NULL,'sigma:5de06a6f-673a-4fc0-8d48-bcfe3837b033','20261004T075000-20261004T075000-1-1678',NULL,NULL,'harmless','{"case":"case-12","confidence":null,"event_gone":false,"named":null,"position":"20261004T075000-20261004T075000-1-1678","reason":"invented: an inventory script asks the version","rule":"sigma:5de06a6f-673a-4fc0-8d48-bcfe3837b033","severity":null,"verdict_id":null}');
INSERT INTO journal VALUES(84,1791105600,'owner-1791105600-000000000','owner_said',NULL,NULL,'command','machine:old-web',NULL,NULL,'not mine','invented: a colleague''s server');
INSERT INTO journal VALUES(85,1791105660,'owner-1791105660-000000000','owner_withdrew',NULL,NULL,'command','machine:old-web',NULL,'not mine',NULL,'replaced by a later statement');
INSERT INTO journal VALUES(86,1791105660,'owner-1791105660-000000000','owner_said',NULL,NULL,'command','machine:old-web',NULL,NULL,'retired','invented: turned off in September');
INSERT INTO journal VALUES(87,1791105900,'sample-1791105900-000000000','sampled','processes','machine:example-mac','match of an indicator from the list','file:machine:example-mac//Users/example/.local/bin/node','matches_indicator',NULL,'[ipv4-addr:value = ''203.0.113.47'']','{"args":["node","-e","require(''net'').connect(80, ''203.0.113.47'')"],"parent":null,"pid":4242,"port":80,"process_group_leader":null,"session_leader":null,"start":1791104500000000,"transport":"tcp","working_directory":null}');
INSERT INTO journal VALUES(88,1791105900,'sample-1791105900-000000000','finding_raised',NULL,'file:machine:example-mac//Users/example/.local/bin/node','indicator.match','f1baebeffc2',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(89,1791105960,'sample-1791105960-000000000','sampled','processes','machine:example-mac','interpreter running code from its command line, detached','file:machine:example-mac//Users/example/.local/bin/node',NULL,NULL,'interpreter given code on its command line','{"args":["node","-e","require(''net'').connect(80, ''203.0.113.47'')"],"parent":null,"pid":4242,"process_group_leader":null,"session_leader":null,"start":1791104500000000,"working_directory":null}');
INSERT INTO journal VALUES(90,1791105960,'sample-1791105960-000000000','finding_raised',NULL,'file:machine:example-mac//Users/example/.local/bin/node','processes.detached-inline-code','f2b4c64433a',NULL,NULL,NULL,'{}');
INSERT INTO journal VALUES(91,1791363600,'1791363600-000000000','run_started',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'');
INSERT INTO journal VALUES(92,1791363600,'1791363600-000000000','changed','watched-places','machine:example-mac','ways a checkout runs code by itself, as present in each','checkout:machine:example-mac/dev/site','holds_autorun_point','.git/hooks, .vscode/tasks.json','.git/config, .git/hooks, .vscode/tasks.json',NULL);
INSERT INTO journal VALUES(93,1791363600,'1791363600-000000000','report',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'8 readers, 1 checkout, 4 components. 1 server known, 1 offered for the sweep, 0 read; 1 retired or disowned by the owner. 1 reading was partial; 3 readings read nothing. Since last run: +0 added, 1 changed, 0 removed; removals unknown where a reading was partial, changes unknown where nothing was read. Watched places: 13 files, 0 new, 0 changed, 0 gone since the last reading; not read in full: hooks in 1 checkout (partial), the content of 1 file. Installed software: 0 application bundles, 0 Homebrew kegs, 0 global npm packages, 0 changed while the version stayed, since the last reading. CISA catalogue: 1 exploited vulnerability, 0 new since the last reading; not compared with anything in this estate, so whether any of them affects it is unknown. Vulnerability data from OSV: crates.io not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; npm not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; PyPI not read: cannot read /Users/example/no-such-input: No such file or directory (os error 2); nothing of it is known yet; no project''s packages could be compared in full; for 2 packages whether a known vulnerability affects them cannot be told. 7 things need a look, none new in this run. You can fix: files their permissions keep closed. Limits of this version: things that could not be read, files this version does not understand yet, ways a project runs code by itself that are not read, places in the home folder where a tool''s settings run code by itself that are not read, list of known vulnerabilities not current, packages whose known vulnerabilities cannot be told, places where code can be set to run by itself not checked on this version of macOS, places where something can be set to start by itself that are not read, scripts that a file which starts by itself runs in turn, vulnerabilities not yet compared with installed software and servers, software of other package managers, and tools installed at other places. No server files: /Users/example/no-such-input is not a folder.');
INSERT INTO journal VALUES(94,1791363640,'1791363600-000000000','run_finished',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'');
INSERT INTO journal VALUES(95,1797780044,'migration','migrated',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'from format 14 to format 15');
INSERT INTO journal VALUES(96,1798374124,'migration','migrated',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'from format 15 to format 16');
INSERT INTO journal VALUES(97,1798459796,'migration','migrated',NULL,NULL,NULL,NULL,NULL,NULL,NULL,'from format 16 to format 17');
CREATE TABLE owner_statement (
    id           INTEGER PRIMARY KEY,
    entity       TEXT NOT NULL REFERENCES entity (id),
    said         TEXT NOT NULL CHECK (said IN ('retired', 'not mine')),
    reason       TEXT NOT NULL,
    made_at      INTEGER NOT NULL,  -- UTC seconds
    withdrawn_at INTEGER,           -- UTC seconds
    via          TEXT               -- how it was given: app, agent or command
);
INSERT INTO owner_statement VALUES(1,'machine:old-web','not mine','invented: a colleague''s server',1791105600,1791105660,'command');
INSERT INTO owner_statement VALUES(2,'machine:old-web','retired','invented: turned off in September',1791105660,NULL,'command');
CREATE TABLE threat (
    source        TEXT NOT NULL,     -- which list, such as 'cisa-kev'
    id            TEXT NOT NULL,     -- the CVE id
    vendor        TEXT NOT NULL,
    product       TEXT NOT NULL,
    name          TEXT NOT NULL,
    date_added    TEXT NOT NULL,     -- as the list gives it
    first_run     TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,  -- UTC seconds
    gone_at       INTEGER,           -- when it left the list, UTC seconds
    gone_run      TEXT,
    PRIMARY KEY (source, id),
    CHECK ((gone_at IS NULL) = (gone_run IS NULL))
);
INSERT INTO threat VALUES('cisa-kev','CVE-2099-0001','Example','Example Server','Example Server Remote Code Execution Vulnerability','2026-09-30','1791100800-000000000',1791100800,NULL,NULL);
CREATE TABLE feed_reading (
    id       INTEGER PRIMARY KEY,
    source   TEXT NOT NULL,
    run_id   TEXT NOT NULL,
    at       INTEGER NOT NULL,       -- UTC seconds
    outcome  TEXT NOT NULL CHECK (outcome IN ('read', 'unchanged', 'failed')),
    reason   TEXT,
    etag     TEXT,                   -- what the source sent, for the next conditional request
    sha256   TEXT,                   -- of the raw copy
    raw_path TEXT,                   -- relative to the store's folder
    entries  INTEGER,                -- how many entries the list held
    CHECK ((outcome = 'failed') = (reason IS NOT NULL))
);
INSERT INTO feed_reading VALUES(1,'cisa-kev','1791100800-000000000',1791100800,'read',NULL,NULL,'be7e20f7ff02ced4a37bfef0b07a7235762070e2e05d4e99f141c15f613c6c1c','raw/1791100800-000000000/cisa-kev.json',1);
INSERT INTO feed_reading VALUES(2,'osv-crates.io','1791100800-000000000',1791100800,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
INSERT INTO feed_reading VALUES(3,'osv-npm','1791100800-000000000',1791100800,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
INSERT INTO feed_reading VALUES(4,'osv-pypi','1791100800-000000000',1791100800,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
INSERT INTO feed_reading VALUES(5,'cisa-kev','1791104400-000000000',1791104400,'read',NULL,NULL,'be7e20f7ff02ced4a37bfef0b07a7235762070e2e05d4e99f141c15f613c6c1c','raw/1791100800-000000000/cisa-kev.json',1);
INSERT INTO feed_reading VALUES(6,'osv-crates.io','1791104400-000000000',1791104400,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
INSERT INTO feed_reading VALUES(7,'osv-npm','1791104400-000000000',1791104400,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
INSERT INTO feed_reading VALUES(8,'osv-pypi','1791104400-000000000',1791104400,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
INSERT INTO feed_reading VALUES(9,'cisa-kev','1791363600-000000000',1791363600,'read',NULL,NULL,'be7e20f7ff02ced4a37bfef0b07a7235762070e2e05d4e99f141c15f613c6c1c','raw/1791100800-000000000/cisa-kev.json',1);
INSERT INTO feed_reading VALUES(10,'osv-crates.io','1791363600-000000000',1791363600,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
INSERT INTO feed_reading VALUES(11,'osv-npm','1791363600-000000000',1791363600,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
INSERT INTO feed_reading VALUES(12,'osv-pypi','1791363600-000000000',1791363600,'failed','cannot read /Users/example/no-such-input: No such file or directory (os error 2)',NULL,NULL,NULL,NULL);
CREATE TABLE advisory (
    source        TEXT NOT NULL,     -- the feed, such as 'osv-npm'
    id            TEXT NOT NULL,
    modified      TEXT NOT NULL,     -- as the record gives it
    withdrawn     TEXT,              -- as the record gives it, when it is withdrawn
    kind          TEXT NOT NULL CHECK (kind IN ('malicious', 'informational', 'vulnerability')),
    summary       TEXT,
    severity      TEXT,              -- GitHub's label, database_specific.severity
    cvss          TEXT NOT NULL,     -- severity[] as a JSON array of {type, score}
    aliases       TEXT NOT NULL,     -- JSON array
    cwe_ids       TEXT NOT NULL,     -- JSON array, database_specific.cwe_ids
    first_run     TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,  -- UTC seconds
    written_run   TEXT NOT NULL,     -- the reading that wrote this version of it
    written_at    INTEGER NOT NULL,
    gone_at       INTEGER,           -- when it left the feed, UTC seconds
    gone_run      TEXT,
    PRIMARY KEY (source, id),
    CHECK ((gone_at IS NULL) = (gone_run IS NULL))
);
CREATE TABLE advisory_affects (
    source        TEXT NOT NULL,
    advisory      TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,     -- as the record gives it
    name          TEXT NOT NULL,     -- as the record gives it
    normalized    TEXT NOT NULL,     -- what a lockfile's name is compared with
    ranges        TEXT NOT NULL,     -- JSON array of {type, events, repo}, events as given
    versions      TEXT NOT NULL,     -- JSON array, as given
    informational TEXT,              -- RustSec's kind of informational advisory
    FOREIGN KEY (source, advisory) REFERENCES advisory (source, id)
);
CREATE TABLE vulnerability_answer (
    checkout   TEXT NOT NULL,      -- the checkout's entity id
    ecosystem  TEXT NOT NULL,
    package    TEXT NOT NULL,      -- the package's name in the registry
    source     TEXT NOT NULL,      -- the feed, such as 'osv-npm'
    advisory   TEXT NOT NULL,
    modified   TEXT NOT NULL,      -- the record's `modified` the answer rests on
    answer     TEXT NOT NULL CHECK (answer IN ('affected', 'unknown', 'not_affected')),
    -- unknown: one of the closed list of reasons; not_affected: 'fixed' or 'not_in_range'
    reason     TEXT NOT NULL,
    detail     TEXT NOT NULL,      -- in the program's words
    entries    TEXT NOT NULL,      -- JSON: [{version, at, from, affected}], at as the lockfile's line
    fixed      TEXT NOT NULL,      -- JSON: the releases the record names as fixing it here
    reading    INTEGER,            -- the feed_reading the data rests on
    read_at    INTEGER,            -- when that reading was made, UTC seconds
    since_run  TEXT NOT NULL,      -- when this answer began
    since_at   INTEGER NOT NULL,
    run_id     TEXT NOT NULL,      -- the run that last gave it
    at         INTEGER NOT NULL,
    PRIMARY KEY (checkout, ecosystem, package, source, advisory)
);
CREATE TABLE vulnerability_answer_past (
    checkout   TEXT NOT NULL,
    ecosystem  TEXT NOT NULL,
    package    TEXT NOT NULL,
    source     TEXT NOT NULL,
    advisory   TEXT NOT NULL,
    modified   TEXT NOT NULL,
    answer     TEXT NOT NULL,
    reason     TEXT NOT NULL,
    detail     TEXT NOT NULL,
    entries    TEXT NOT NULL,
    fixed      TEXT NOT NULL,
    reading    INTEGER,
    read_at    INTEGER,
    since_run  TEXT NOT NULL,
    since_at   INTEGER NOT NULL,
    run_id     TEXT NOT NULL,
    at         INTEGER NOT NULL,
    until_run  TEXT NOT NULL,
    until_at   INTEGER NOT NULL
);
CREATE TABLE vulnerability_place (
    checkout        TEXT NOT NULL,
    ecosystem       TEXT NOT NULL,
    lockfiles       TEXT NOT NULL CHECK (lockfiles IN ('full', 'partial', 'not_read')),
    lockfiles_why   TEXT,
    feed            TEXT NOT NULL CHECK (feed IN ('current', 'not_current')),
    feed_why        TEXT,
    reading         INTEGER,
    read_at         INTEGER,
    run_id          TEXT NOT NULL,
    at              INTEGER NOT NULL,
    PRIMARY KEY (checkout, ecosystem)
);
INSERT INTO vulnerability_place VALUES('checkout:machine:example-mac/dev/site','npm','full',NULL,'not_current','it has never been read',NULL,NULL,'1791363600-000000000',1791363600);
CREATE TABLE vulnerability_linked (
    cve       TEXT NOT NULL,
    source    TEXT NOT NULL,
    advisory  TEXT NOT NULL,
    PRIMARY KEY (cve, source, advisory)
);
CREATE TABLE finding (
    id             TEXT PRIMARY KEY,
    rule           TEXT NOT NULL,
    about          TEXT NOT NULL REFERENCES entity (id),
    -- 1 for the first finding of a rule about a thing; one more each time it is found again
    -- after the owner has seen the one before.
    occurrence     INTEGER NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('open', 'expected', 'seen', 'cleared')),
    change         TEXT,  -- what the latest occurrence was: new, changed, gone, not read or
                          -- first read
    first_seen_at  INTEGER NOT NULL,
    first_seen_run TEXT NOT NULL,
    last_seen_at   INTEGER NOT NULL,
    last_seen_run  TEXT NOT NULL,
    answered_at    INTEGER,  -- the owner's latest answer
    -- 1 once it was found again after that answer, whatever the clock; an answer sets it to 0.
    found_since_answer INTEGER NOT NULL DEFAULT 0 CHECK (found_since_answer IN (0, 1)),
    reason         TEXT,     -- given with `expected`, and with `seen` when one was given
    until_at       INTEGER,  -- when an `expected` mark ends
    via            TEXT,     -- how the answer was given: app, agent or command
    UNIQUE (rule, about, occurrence)
);
INSERT INTO finding VALUES('fa1bcf6e6cb','watched.autostart','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist',1,'open','new',1791104400,'1791104400-000000000',1791104400,'1791104400-000000000',NULL,0,NULL,NULL,NULL);
INSERT INTO finding VALUES('fbb00986139','watched.shell-profile','file:machine:example-mac/.zshrc',1,'seen','changed',1791104400,'1791104400-000000000',1791104400,'1791104400-000000000',1791105000,0,'invented: the person added the line',NULL,'app');
INSERT INTO finding VALUES('fb65c1bb64a','watched.ssh-access','file:machine:example-mac/.ssh/authorized_keys',1,'open','not read',1791104400,'1791104400-000000000',1791104400,'1791104400-000000000',NULL,0,NULL,NULL,NULL);
INSERT INTO finding VALUES('fd6c15267f4','autorun.folder-open','file:machine:example-mac/dev/site/.vscode/tasks.json',1,'open','new',1791104400,'1791104400-000000000',1791104400,'1791104400-000000000',NULL,0,NULL,NULL,NULL);
INSERT INTO finding VALUES('f9e64f966a2','elastic:afdca1e0-0f8a-4fcf-9e1e-95e09791e3cd','machine:example-mac',1,'open','new',1791104400,'1791104400-000000000',1791104400,'1791104400-000000000',NULL,0,NULL,NULL,NULL);
INSERT INTO finding VALUES('f1eff102f0f','elastic:e3f5a566-df31-40cc-987c-24bc4bb94ba5','machine:example-mac',1,'expected','new',1791104400,'1791104400-000000000',1791104400,'1791104400-000000000',1791105060,0,'invented: the person''s own backup tool writes it, agreed in the conversation',1791191460,'agent');
INSERT INTO finding VALUES('f12f08cf095','verdict.suspicious:watched.autostart','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist',1,'open','new',1791105300,'verdict-1791105300-000000000',1791105300,'verdict-1791105300-000000000',NULL,0,NULL,NULL,NULL);
INSERT INTO finding VALUES('f1baebeffc2','indicator.match','file:machine:example-mac//Users/example/.local/bin/node',1,'open','new',1791105900,'sample-1791105900-000000000',1791105900,'sample-1791105900-000000000',NULL,0,NULL,NULL,NULL);
INSERT INTO finding VALUES('f2b4c64433a','processes.detached-inline-code','file:machine:example-mac//Users/example/.local/bin/node',1,'open','new',1791105960,'sample-1791105960-000000000',1791105960,'sample-1791105960-000000000',NULL,0,NULL,NULL,NULL);
CREATE TABLE finding_basis (
    finding TEXT NOT NULL REFERENCES finding (id),
    journal INTEGER NOT NULL
);
INSERT INTO finding_basis VALUES('fa1bcf6e6cb',56);
INSERT INTO finding_basis VALUES('fa1bcf6e6cb',57);
INSERT INTO finding_basis VALUES('fa1bcf6e6cb',58);
INSERT INTO finding_basis VALUES('fbb00986139',59);
INSERT INTO finding_basis VALUES('fb65c1bb64a',60);
INSERT INTO finding_basis VALUES('fd6c15267f4',61);
INSERT INTO finding_basis VALUES('fd6c15267f4',62);
INSERT INTO finding_basis VALUES('fd6c15267f4',63);
INSERT INTO finding_basis VALUES('f9e64f966a2',74);
INSERT INTO finding_basis VALUES('f1eff102f0f',76);
INSERT INTO finding_basis VALUES('f12f08cf095',81);
INSERT INTO finding_basis VALUES('f1baebeffc2',87);
INSERT INTO finding_basis VALUES('f2b4c64433a',89);
CREATE TABLE session_file (
    path     BLOB PRIMARY KEY,
    inode    INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    settled  INTEGER NOT NULL,
    position INTEGER NOT NULL,
    digest   TEXT NOT NULL,
    folders  TEXT NOT NULL,
    unparsed INTEGER NOT NULL
);
INSERT INTO session_file VALUES(x'2f55736572732f6578616d706c652f2e636c617564652f70726f6a656374732f2d55736572732d6578616d706c652d6465762d736974652f306633612e6a736f6e6c',4100001,1791356400000000000,1,34,'0c19f9455e40baca0767d97d98ff85ac93eb327fc7146b4c9f512b415bda8bff','["/Users/example/dev/site"]',0);
CREATE TABLE verdict (
    id         INTEGER PRIMARY KEY,
    at         INTEGER NOT NULL,
    journal    INTEGER NOT NULL,  -- its entry in the journal, `verdict`
    kind       TEXT NOT NULL CHECK (kind IN ('suspicious', 'harmless')),
    named      TEXT,              -- the finding it named, as sent
    position   TEXT,              -- or the match it named: its position and its rule, as sent
    rule       TEXT,
    finding    TEXT REFERENCES finding (id),  -- the `verdict.suspicious` finding; NULL when harmless
    raised     INTEGER NOT NULL,  -- it raised that occurrence
    severity   TEXT,
    confidence TEXT,
    reason     TEXT NOT NULL,     -- text from the response layer
    case_ref   TEXT NOT NULL,     -- text from the response layer
    verdict_id TEXT,              -- the response layer's id for it, a token kept as sent; NULL when not given
    event_gone INTEGER NOT NULL,  -- about a match whose line was no longer in the log: no event read
    CHECK ((named IS NULL) = (position IS NOT NULL AND rule IS NOT NULL))
);
INSERT INTO verdict VALUES(1,1791105300,81,'suspicious','fa1bcf6e6cb',NULL,NULL,'f12f08cf095',1,'medium','low','invented: the helper is not one the person knows','case-11','invented-verdict-1',0);
INSERT INTO verdict VALUES(2,1791105320,83,'harmless',NULL,'20261004T075000-20261004T075000-1-1678','sigma:5de06a6f-673a-4fc0-8d48-bcfe3837b033',NULL,0,NULL,NULL,'invented: an inventory script asks the version','case-12',NULL,0);
CREATE TABLE event_level (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    read_at   INTEGER NOT NULL,  -- the latest reading, UTC seconds
    state     TEXT NOT NULL,     -- not_installed, running, refused, failing, silent, failed
    written   INTEGER,           -- when the log was last written to, UTC seconds
    said_by   TEXT,              -- eslogger or scripts, when refused or failing
    said      TEXT,              -- the last line it printed, text from a source
    reason    TEXT,              -- why the reading failed
    last_seq  INTEGER,           -- seq_num of the latest exec read, NULL before any
    version   INTEGER,           -- the message version of the latest exec read
    counted   TEXT,              -- the SHA-256 of the last note of a deletion counted
    evaluated_at INTEGER,        -- when how far the log was read was last committed
    evaluator INTEGER,           -- the evaluator that wrote last, new at each start of its thread
    evaluator_at_end INTEGER,    -- whether its last write reached the end of the log, nothing left
    evaluator_at INTEGER,        -- when it wrote last, UTC seconds
    removed_seq INTEGER NOT NULL DEFAULT 0,  -- the largest seq of rule_line ever removed
    last_run  INTEGER            -- run of the filter the held sequence numbers were taken in, NULL before any or after migration
);
INSERT INTO event_level VALUES(1,1791363600,'running',1791363540,NULL,NULL,NULL,1,10,NULL,1791363600,NULL,NULL,NULL,5,20261007084500);
CREATE TABLE event_file (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    name   TEXT NOT NULL UNIQUE,
    inode  INTEGER NOT NULL,
    head_len INTEGER NOT NULL, -- how many of its first bytes were hashed, at most `HEAD`
    head   TEXT NOT NULL,     -- their SHA-256: nothing of a line is kept
    offset INTEGER NOT NULL,
    ended  INTEGER NOT NULL,  -- it was read to its end once its hour was over (`FileAt::ended`)
    gone   INTEGER NOT NULL   -- it left the folder and was charged then; a note for it is not counted
);
INSERT INTO event_file VALUES(3,'exec-20261004T075000-20261004T085000.jsonl',107976623,64,'694e34dc16d4588443ae01c9cfe69d1251b453a82508b4523acc9c10602a5294',4279,1,0);
INSERT INTO event_file VALUES(4,'exec-20261004T075000-20261004T075000.jsonl',107976524,64,'c836c474ca332341b55fcb2fe5ea0d12da69048c89ca295406e0a1f435cae2aa',2538,1,1);
INSERT INTO event_file VALUES(6,'exec-20261007T084500-20261007T084500.jsonl',107976656,64,'c836c474ca332341b55fcb2fe5ea0d12da69048c89ca295406e0a1f435cae2aa',837,0,0);
CREATE TABLE event_count (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    journal_seq  INTEGER NOT NULL,  -- the journal's largest seq when the row was begun
    at           INTEGER NOT NULL,  -- when it was begun
    starts       INTEGER NOT NULL,  -- program starts read
    lost         INTEGER NOT NULL,  -- program starts missing from the numbering
    unknown_gaps INTEGER NOT NULL,  -- times the numbering started again: losses of unknown size
    unreadable   INTEGER NOT NULL,  -- lines that could not be read or were longer than `LINE`
    other        INTEGER NOT NULL,  -- messages of a kind this reader does not read
    removed_cap  INTEGER NOT NULL,  -- log files deleted to stay under the size cap
    removed_unread INTEGER NOT NULL, -- log files deleted before they were read to their end
    files        INTEGER NOT NULL,  -- file events read
    files_lost   INTEGER NOT NULL,  -- file events missing from the numbering
    files_unknown_gaps INTEGER NOT NULL, -- times their numbering started again
    files_unreadable INTEGER NOT NULL, -- file events that could not be made out
    seq_shadowed INTEGER NOT NULL   -- events judged in a shadow, where a sequence may be cut (`sequences`)
, forks_lost INTEGER NOT NULL DEFAULT 0);
INSERT INTO event_count VALUES(2,72,1791104400,4,1,0,1,0,0,0,2,0,0,0,3,0);
INSERT INTO event_count VALUES(3,92,1791363600,1,0,1,0,0,0,0,0,0,0,0,1,0);
CREATE TABLE event_total (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    starts       INTEGER NOT NULL,
    lost         INTEGER NOT NULL,
    unknown_gaps INTEGER NOT NULL,
    unreadable   INTEGER NOT NULL,
    other        INTEGER NOT NULL,
    removed_cap  INTEGER NOT NULL,
    removed_unread INTEGER NOT NULL,
    files        INTEGER NOT NULL,
    files_lost   INTEGER NOT NULL,
    files_unknown_gaps INTEGER NOT NULL,
    files_unreadable INTEGER NOT NULL,
    seq_shadowed INTEGER NOT NULL,
    lacked_0     INTEGER NOT NULL,
    lacked_1     INTEGER NOT NULL,
    lacked_2     INTEGER NOT NULL,
    lacked_3     INTEGER NOT NULL,
    lacked_4     INTEGER NOT NULL,
    parents_own_start     INTEGER NOT NULL,
    parents_launchd       INTEGER NOT NULL,
    parents_image_at_fork INTEGER NOT NULL,
    parents_not_found     INTEGER NOT NULL
, forks_lost INTEGER NOT NULL DEFAULT 0, parents_forked INTEGER NOT NULL DEFAULT 0);
INSERT INTO event_total VALUES(1,8,1,1,1,0,0,0,2,0,0,0,6,0,0,0,0,0,1,0,3,4,0,0);
CREATE TABLE rule_match (
    hour    INTEGER NOT NULL,  -- the reading's time, UTC seconds divided by 3600
    rule    TEXT NOT NULL,     -- the rule's id
    matches INTEGER NOT NULL,
    PRIMARY KEY (hour, rule)
);
INSERT INTO rule_match VALUES(497528,'5de06a6f-673a-4fc0-8d48-bcfe3837b033',1);
INSERT INTO rule_match VALUES(497529,'afdca1e0-0f8a-4fcf-9e1e-95e09791e3cd',1);
INSERT INTO rule_match VALUES(497529,'e3f5a566-df31-40cc-987c-24bc4bb94ba5',1);
CREATE TABLE rule_finding (
    finding TEXT PRIMARY KEY REFERENCES finding (id),
    matches INTEGER NOT NULL
);
INSERT INTO rule_finding VALUES('f9e64f966a2',1);
INSERT INTO rule_finding VALUES('f1eff102f0f',1);
CREATE TABLE rule_evidence (
    finding           TEXT NOT NULL REFERENCES finding (id),
    read_at           INTEGER NOT NULL,
    timestamp         TEXT NOT NULL,
    executable        TEXT NOT NULL,
    args              TEXT NOT NULL,  -- a JSON array of strings
    parent_executable TEXT,
    working_directory TEXT,
    pid               INTEGER NOT NULL,
    parent_pid        INTEGER,
    user_id           INTEGER,
    signing_id        TEXT,
    team_id           TEXT,
    platform_binary   INTEGER,
    who               TEXT NOT NULL,  -- the rest of who the processes are, `Who` as JSON
    parent_found      TEXT,           -- how the parent was found, a word of `parents::Found`
    parent_program    TEXT,           -- its program, when known
    parent_cause      TEXT,           -- why its arguments are not known, a word of `parents::Cause`
    parent_args       TEXT,           -- its arguments, cut, a JSON array of strings, when known
    occurrence        INTEGER,        -- a sequence's completion, its row of the record; NULL for one event
    step              INTEGER,        -- and the step, from 0, the last included; NULL for one event
    responsible_program TEXT          -- the stand-in the rule judged the start by, when found
);
INSERT INTO rule_evidence VALUES('f9e64f966a2',1791104400,'2026-10-04T08:53:00.000000000Z','/usr/bin/sh','["-bash"]','/usr/bin/login','/Users/example',39001,40101,501,NULL,NULL,0,'{"codesigning_flags":570522385,"instigator":{"pid":39001,"pid_version":1001,"started":"2026-10-04T08:53:00.000000000Z","user_id":501,"users":{"group_id":20,"real_group_id":20,"real_user_id":501}},"instigator_codesigning_flags":null,"instigator_platform_binary":null,"instigator_signing_id":null,"instigator_team_id":null,"parent":{"pid":40101,"pid_version":1000,"started":null,"user_id":null,"users":{"group_id":null,"real_group_id":null,"real_user_id":null}},"pid_version":1002,"process_group":39001,"responsible":{"pid":null,"pid_version":null,"started":null,"user_id":null,"users":{"group_id":null,"real_group_id":null,"real_user_id":null}},"script":null,"started":"2026-10-04T08:53:00.000000000Z","users":{"group_id":20,"real_group_id":20,"real_user_id":501}}',NULL,NULL,NULL,NULL,12,0,NULL);
INSERT INTO rule_evidence VALUES('f9e64f966a2',1791104400,'2026-10-04T08:53:02.500000000Z','/usr/bin/curl','["curl","-o"]','/usr/bin/sh','/Users/example',40102,39001,501,NULL,NULL,0,'{"codesigning_flags":570522385,"instigator":{"pid":40102,"pid_version":1003,"started":"2026-10-04T08:53:02.500000000Z","user_id":501,"users":{"group_id":20,"real_group_id":20,"real_user_id":501}},"instigator_codesigning_flags":null,"instigator_platform_binary":null,"instigator_signing_id":null,"instigator_team_id":null,"parent":{"pid":39001,"pid_version":1002,"started":null,"user_id":null,"users":{"group_id":null,"real_group_id":null,"real_user_id":null}},"pid_version":1004,"process_group":40102,"responsible":{"pid":39001,"pid_version":1002,"started":null,"user_id":null,"users":{"group_id":null,"real_group_id":null,"real_user_id":null}},"script":null,"started":"2026-10-04T08:53:02.500000000Z","users":{"group_id":20,"real_group_id":20,"real_user_id":501}}','own_start','/usr/bin/sh',NULL,'["-bash"]',12,1,'/usr/bin/sh');
CREATE TABLE event_files (
    kind      TEXT PRIMARY KEY,
    collected INTEGER NOT NULL,
    why       TEXT,              -- why it is not counted as collected, the program's words
    last_seq  INTEGER
, passed INTEGER NOT NULL DEFAULT 0);
INSERT INTO event_files VALUES('create',1,NULL,2,0);
INSERT INTO event_files VALUES('rename',1,NULL,NULL,0);
INSERT INTO event_files VALUES('deleteextattr',1,NULL,5,0);
INSERT INTO event_files VALUES('gatekeeper_user_override',1,NULL,1,0);
CREATE TABLE rule_line (
    seq     INTEGER PRIMARY KEY AUTOINCREMENT,
    file    INTEGER NOT NULL REFERENCES event_file (id),
    offset  INTEGER NOT NULL,
    line    TEXT NOT NULL,   -- the first `LINE_HASH` characters of the line's SHA-256
    rule    TEXT NOT NULL,
    finding TEXT REFERENCES finding (id),
    parent_found   TEXT,     -- own_start, launchd, image_at_fork or not_found; NULL for a file event
    parent_program TEXT,     -- the parent's program, when known
    parent_cause   TEXT,     -- why its arguments are not known, a word of `parents::Cause`
    parent_file    TEXT,     -- for own_start, its own line: the log file's name,
    parent_inode   INTEGER,  -- its inode
    parent_offset  INTEGER,  -- and where the line begins
    not_judged     TEXT,     -- NULL for a match; why the rule could not judge it: parent_not_known or effective_parent_not_known
    responsible_program TEXT, parent_pid INTEGER, parent_pid_version INTEGER, -- the responsible process's program, when found; NULL for a file event
    UNIQUE (file, offset, rule)
);
INSERT INTO rule_line VALUES(6,3,0,'129a08978a1b251fa34fb1a207912840','elastic:30cb6dea-ce4d-4685-bd6c-9ff5b1904781',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(7,3,0,'129a08978a1b251fa34fb1a207912840','elastic:48d7f54d-c29e-4430-93a9-9db6b5892270',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(8,3,0,'129a08978a1b251fa34fb1a207912840','elastic-behaviour:7f1ac069-ff3b-498e-8e2e-535cc89ba583',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(9,3,0,'129a08978a1b251fa34fb1a207912840','elastic-behaviour:fba012f6-7aa8-448e-8f59-cdecce2845b5',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(10,3,0,'129a08978a1b251fa34fb1a207912840','elastic:0871a5d8-6b5f-4a12-a568-fd7bc05bd8db',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(11,3,835,'38531ad82be847bede2bbbcbd7ae226e','elastic:30cb6dea-ce4d-4685-bd6c-9ff5b1904781',NULL,'image_at_fork','/usr/bin/login','parent_start_not_in_log',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(12,3,1676,'f66bba440f16dd7236815ea188e61c8b','elastic:afdca1e0-0f8a-4fcf-9e1e-95e09791e3cd','f9e64f966a2','own_start','/usr/bin/sh',NULL,'exec-20261004T075000-20261004T085000.jsonl',107976623,835,NULL,'/usr/bin/sh',NULL,NULL);
INSERT INTO rule_line VALUES(13,3,2547,'bb88a187f5f3214416732017afa8bc3e','elastic:48d7f54d-c29e-4430-93a9-9db6b5892270',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(14,3,2547,'bb88a187f5f3214416732017afa8bc3e','elastic-behaviour:7f1ac069-ff3b-498e-8e2e-535cc89ba583',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(15,3,2547,'bb88a187f5f3214416732017afa8bc3e','elastic-behaviour:d169079a-3495-40ce-9fde-387852b201de',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(16,3,2547,'bb88a187f5f3214416732017afa8bc3e','elastic-behaviour:fba012f6-7aa8-448e-8f59-cdecce2845b5',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(17,3,2547,'bb88a187f5f3214416732017afa8bc3e','elastic:0871a5d8-6b5f-4a12-a568-fd7bc05bd8db',NULL,'not_found',NULL,'lost',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(18,3,3836,'449280d7d2baf9bac196686227d19d67','elastic:e3f5a566-df31-40cc-987c-24bc4bb94ba5','f1eff102f0f',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL);
INSERT INTO rule_line VALUES(19,6,0,'c55b194601affcffd828c5c6b477d662','elastic:30cb6dea-ce4d-4685-bd6c-9ff5b1904781',NULL,'not_found',NULL,'restart',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(20,6,0,'c55b194601affcffd828c5c6b477d662','elastic:48d7f54d-c29e-4430-93a9-9db6b5892270',NULL,'not_found',NULL,'restart',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(21,6,0,'c55b194601affcffd828c5c6b477d662','elastic-behaviour:7f1ac069-ff3b-498e-8e2e-535cc89ba583',NULL,'not_found',NULL,'restart',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(22,6,0,'c55b194601affcffd828c5c6b477d662','elastic-behaviour:fba012f6-7aa8-448e-8f59-cdecce2845b5',NULL,'not_found',NULL,'restart',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
INSERT INTO rule_line VALUES(23,6,0,'c55b194601affcffd828c5c6b477d662','elastic:0871a5d8-6b5f-4a12-a568-fd7bc05bd8db',NULL,'not_found',NULL,'restart',NULL,NULL,NULL,'parent_not_known',NULL,NULL,NULL);
CREATE TABLE rule_step (
    seq     INTEGER NOT NULL REFERENCES rule_line (seq),
    step    INTEGER NOT NULL,
    file    TEXT NOT NULL,
    inode   INTEGER NOT NULL,
    offset  INTEGER NOT NULL,
    line    TEXT NOT NULL,   -- the first `LINE_HASH` characters of the line's SHA-256
    PRIMARY KEY (seq, step)
);
INSERT INTO rule_step VALUES(12,0,'exec-20261004T075000-20261004T085000.jsonl',107976623,835,'38531ad82be847bede2bbbcbd7ae226e');
CREATE TABLE rule_file_evidence (
    finding         TEXT NOT NULL REFERENCES finding (id),
    read_at         INTEGER NOT NULL,
    timestamp       TEXT NOT NULL,
    action          TEXT NOT NULL,  -- create, rename, deleteextattr or gatekeeper_user_override
    path            TEXT NOT NULL,  -- the file created, renamed to, whose attribute was removed or whose Gatekeeper check was overridden
    source          TEXT,           -- a rename's source
    executable      TEXT NOT NULL,  -- the program that did it
    signing_id      TEXT,
    team_id         TEXT,
    platform_binary INTEGER,
    codesigning_flags INTEGER,
    instigator      TEXT NOT NULL,  -- who the program is, `Identity` as JSON
    occurrence      INTEGER,        -- as in `rule_evidence`
    step            INTEGER,
    attribute       TEXT            -- the extended attribute removed, for deleteextattr
);
INSERT INTO rule_file_evidence VALUES('f1eff102f0f',1791104400,'2026-10-04T08:55:00.000000Z','create','/Users/example/Library/LaunchAgents/.hidden.plist',NULL,'/usr/bin/touch','com.example.tool',NULL,0,570522385,'{"pid":4402,"pid_version":13403,"started":"2026-10-04T08:40:00.000000Z","user_id":501,"users":{"group_id":20,"real_group_id":20,"real_user_id":501}}',NULL,NULL,NULL);
CREATE TABLE event_arrival (
    kind   TEXT NOT NULL,     -- program_start or file_event
    keep   TEXT NOT NULL,     -- identity, script or signature
    kept   INTEGER NOT NULL,  -- whether the latest line of the kind holds its key
    filled INTEGER,           -- while it arrives, the time of the first line that gave it a value
    stopped INTEGER,          -- when it no longer arrives, since when
    quiet  INTEGER NOT NULL DEFAULT 0,  -- while it arrives, lines in a row since without a value
    quiet_from INTEGER NOT NULL,  -- and the time of the first of them, 0 while there are none
    PRIMARY KEY (kind, keep)
);
INSERT INTO event_arrival VALUES('program_start','identity',1,1791100270,NULL,0,0);
INSERT INTO event_arrival VALUES('program_start','script',1,NULL,NULL,0,0);
INSERT INTO event_arrival VALUES('program_start','signature',1,1791100270,NULL,0,0);
INSERT INTO event_arrival VALUES('file_event','identity',1,1791104070,NULL,0,0);
INSERT INTO event_arrival VALUES('file_event','signature',1,1791104070,NULL,0,0);
CREATE TABLE event_marks (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    pending INTEGER NOT NULL
, passed INTEGER NOT NULL DEFAULT 0);
INSERT INTO event_marks VALUES(1,0,0);
CREATE TABLE event_cap (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    bytes INTEGER,  -- NULL when it could not be read
    why   TEXT      -- the program's words, NULL when it was read
);
INSERT INTO event_cap VALUES(1,2147483648,NULL);
CREATE TABLE tracked_process (
    pid            INTEGER NOT NULL,  -- process.pid
    start          INTEGER NOT NULL,  -- process.start, microseconds since the epoch
    executable     TEXT NOT NULL,     -- process.executable
    interpreter    TEXT NOT NULL,     -- the kind in the interpreter table
    shape          TEXT NOT NULL,     -- what the rule derived from the command line
    -- process.interactive: some sample saw it with a controlling terminal.
    interactive    INTEGER NOT NULL,
    code_signature TEXT,              -- who signed the executable, as `signed_by` says it
    first_seen_at  INTEGER NOT NULL,
    first_seen_run TEXT NOT NULL,
    last_seen_at   INTEGER NOT NULL,
    last_seen_run  TEXT NOT NULL,
    PRIMARY KEY (pid, start)
);
INSERT INTO tracked_process VALUES(4242,1791104500000000,'/Users/example/.local/bin/node','node','interpreter given code on its command line',0,NULL,1791105900,'sample-1791105900-000000000',1791105960,'sample-1791105960-000000000');
CREATE TABLE matched_connection (
    pid           INTEGER NOT NULL,
    start         INTEGER NOT NULL,
    indicator     TEXT NOT NULL,     -- the STIX comparison it matched
    executable    TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    PRIMARY KEY (pid, start, indicator)
);
INSERT INTO matched_connection VALUES(4242,1791104500000000,'[ipv4-addr:value = ''203.0.113.47'']','/Users/example/.local/bin/node',1791105900,1791105960);
CREATE TABLE last_sample (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    at          INTEGER NOT NULL,
    processes   INTEGER NOT NULL,
    connections INTEGER NOT NULL
);
INSERT INTO last_sample VALUES(1,1791105960,2,1);
CREATE TABLE unit_read (
    reader TEXT NOT NULL,
    kind   TEXT NOT NULL,
    unit   TEXT NOT NULL,     -- a path as ids name it: a file, or a folder that was listed
    how    TEXT NOT NULL CHECK (how IN ('read', 'seen')),
    run_id TEXT NOT NULL,     -- the first run that did
    at     INTEGER NOT NULL,  -- UTC seconds
    PRIMARY KEY (reader, kind, unit, how)
);
INSERT INTO unit_read VALUES('checkouts','checkouts under the home folder','.','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('checkouts','checkouts under the home folder','dev','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('checkouts','checkouts under the home folder','Library','seen','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('checkouts','checkouts under the home folder','.ssh','seen','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('checkouts','checkouts under the home folder','dev','seen','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('checkouts','checkouts under the home folder','dev/site','seen','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','programs that launch agents, daemons and login hooks run','Library/LaunchAgents/org.example.sync.plist','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','programs that launch agents, daemons and login hooks run','/Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','programs that launch agents, daemons and login hooks run','/Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','launch agents and daemons','Library/LaunchAgents','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','launch agents and daemons','Library/LaunchAgents/org.example.sync.plist','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','launch agents and daemons','/Library/LaunchAgents','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','launch agents and daemons','/Library/LaunchDaemons','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','launch agents and daemons','/Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','launch agents and daemons','/Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','login and logout hooks in the login window''s preferences','/Library/Preferences/com.apple.loginwindow.plist','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','login and logout hooks in the login window''s preferences','Library/Preferences/com.apple.loginwindow.plist','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','/etc/zshenv','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','/etc/zprofile','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','/etc/zshrc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','/etc/zlogin','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','/etc/zlogout','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','/etc/profile','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','/etc/bashrc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.zshenv','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.zprofile','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.zshrc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.zlogin','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.zlogout','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.bash_profile','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.bash_login','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.profile','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.bashrc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','shell profiles of zsh and bash','.bash_logout','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','ssh access files','.ssh/config','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','ssh access files','.ssh/authorized_keys','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','ssh access files','.ssh/rc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','ssh access files','/etc/ssh/ssh_config','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','ssh access files','/etc/ssh/sshd_config','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','ssh access files','/etc/ssh/ssh_config.d','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','ssh access files','/etc/ssh/sshd_config.d','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','PAM policies and modules, and authorization plugins','/etc/pam.d','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','PAM policies and modules, and authorization plugins','/etc/pam.conf','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','PAM policies and modules, and authorization plugins','/usr/local/etc/pam.d','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','PAM policies and modules, and authorization plugins','/usr/local/etc/pam.conf','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','PAM policies and modules, and authorization plugins','/usr/local/lib/pam','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','PAM policies and modules, and authorization plugins','/Library/Security/SecurityAgentPlugins','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','hooks in the checkout''s .git folder','dev/site/.git/hooks','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','hooks in the checkout''s .git folder','dev/site/.git/hooks/pre-commit','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','editor tasks set to run when a checkout''s folder is opened','dev/site/.vscode/tasks.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.vscode/settings.json of each checkout, the part that runs by itself','dev/site/.vscode/settings.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','*.code-workspace of each checkout, the part that runs by itself','dev/site','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.vscode/mcp.json of each checkout, the part that runs by itself','dev/site/.vscode/mcp.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.claude/settings.json of each checkout, the part that runs by itself','dev/site/.claude/settings.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.claude/settings.local.json of each checkout, the part that runs by itself','dev/site/.claude/settings.local.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.mcp.json of each checkout, the part that runs by itself','dev/site/.mcp.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.cursor/mcp.json of each checkout, the part that runs by itself','dev/site/.cursor/mcp.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.cursor/hooks.json of each checkout, the part that runs by itself','dev/site/.cursor/hooks.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.gemini/settings.json of each checkout, the part that runs by itself','dev/site/.gemini/settings.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','package.json of each checkout, the part that runs by itself','dev/site/package.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.pnpmfile.cjs, .pnpmfile.mjs of each checkout, the part that runs by itself','dev/site/.pnpmfile.cjs','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.pnpmfile.cjs, .pnpmfile.mjs of each checkout, the part that runs by itself','dev/site/.pnpmfile.mjs','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part that runs by itself','dev/site/.pre-commit-config.yaml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part that runs by itself','dev/site/.pre-commit-config.yml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part that runs by itself','dev/site/prek.toml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/_/h','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/pre-commit','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/pre-merge-commit','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/prepare-commit-msg','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/commit-msg','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/post-commit','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/applypatch-msg','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/pre-applypatch','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/post-applypatch','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/pre-rebase','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/post-rewrite','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/post-checkout','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/post-merge','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/pre-push','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that runs by itself','dev/site/.husky/pre-auto-gc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.husky/_/husky.sh of each checkout, the part that runs by itself','dev/site/.husky/_/husky.sh','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook.yml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook.yaml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook.jsonc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook.toml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook.yml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook.yaml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook.jsonc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook.toml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook.yml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook.yaml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook.jsonc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook.toml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook-local.yml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook-local.yaml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook-local.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook-local.jsonc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/lefthook-local.toml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook-local.yml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook-local.yaml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook-local.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook-local.jsonc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.lefthook-local.toml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook-local.yml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook-local.yaml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook-local.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook-local.jsonc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part that runs by itself','dev/site/.config/lefthook-local.toml','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.devcontainer/devcontainer.json, .devcontainer.json of each checkout, the part that runs by itself','dev/site/.devcontainer/devcontainer.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','.devcontainer/devcontainer.json, .devcontainer.json of each checkout, the part that runs by itself','dev/site/.devcontainer.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/.claude/settings.json, the part that runs by itself','.claude/settings.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/.claude.json, the part that runs by itself','.claude.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/Library/Application Support/Claude/claude_desktop_config.json, the part that runs by itself','Library/Application Support/Claude/claude_desktop_config.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/.cursor/mcp.json, the part that runs by itself','.cursor/mcp.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/.cursor/hooks.json, the part that runs by itself','.cursor/hooks.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/.gemini/settings.json, the part that runs by itself','.gemini/settings.json','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/.config/husky/init.sh, ~/.huskyrc, the part that runs by itself','.config/husky/init.sh','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/.config/husky/init.sh, ~/.huskyrc, the part that runs by itself','.huskyrc','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','~/.vscode/extensions, every folder by name','.vscode/extensions','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','programs that launch agents, daemons and login hooks run','/Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','programs that launch agents, daemons and login hooks run','/Users/example/bin/sync','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','programs that launch agents, daemons and login hooks run','/usr/bin/eslogger','read','1791100800-000000000',1791100800);
INSERT INTO unit_read VALUES('watched-places','programs that launch agents, daemons and login hooks run','Library/LaunchAgents/org.example.helper.plist','read','1791104400-000000000',1791104400);
INSERT INTO unit_read VALUES('watched-places','launch agents and daemons','Library/LaunchAgents/org.example.helper.plist','read','1791104400-000000000',1791104400);
INSERT INTO unit_read VALUES('watched-places','programs that launch agents, daemons and login hooks run','/Users/example/.local/bin/helper','read','1791104400-000000000',1791104400);
CREATE TABLE unit_unread (
    reader TEXT NOT NULL,
    kind   TEXT NOT NULL,
    unit   TEXT NOT NULL,
    run_id TEXT NOT NULL,     -- the run that judged it
    PRIMARY KEY (reader, kind, unit)
);
INSERT INTO unit_unread VALUES('watched-places','content of a watched file','file:machine:example-mac/.ssh/authorized_keys','1791363600-000000000');
CREATE TABLE part_read (
    reader TEXT NOT NULL,
    kind TEXT NOT NULL,
    unit TEXT NOT NULL,
    part TEXT NOT NULL,
    run_id TEXT NOT NULL,
    PRIMARY KEY (reader, kind, unit, part)
);
INSERT INTO part_read VALUES('watched-places','hooks in the checkout''s .git folder','dev/site/.git/config','core.hooksPath','1791100800-000000000');
CREATE TABLE part_unread (
    reader TEXT NOT NULL,
    kind TEXT NOT NULL,
    unit TEXT NOT NULL,
    part TEXT NOT NULL,
    run_id TEXT NOT NULL,
    PRIMARY KEY (reader, kind, unit, part)
);
INSERT INTO part_unread VALUES('watched-places','hooks in the checkout''s .git folder','dev/site/.git/config','core.hooksPath','1791363600-000000000');
CREATE TABLE watched_unit (
    kind TEXT NOT NULL,
    scope TEXT NOT NULL,
    subject TEXT NOT NULL,
    path TEXT NOT NULL,
    part TEXT NOT NULL,
    PRIMARY KEY (kind, scope, subject)
);
INSERT INTO watched_unit VALUES('launch agents and daemons','machine:example-mac','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','/Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist','');
INSERT INTO watched_unit VALUES('launch agents and daemons','machine:example-mac','file:machine:example-mac/Library/LaunchAgents/org.example.sync.plist','Library/LaunchAgents/org.example.sync.plist','');
INSERT INTO watched_unit VALUES('launch agents and daemons','machine:example-mac','file:machine:example-mac//Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','/Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist','');
INSERT INTO watched_unit VALUES('shell profiles of zsh and bash','machine:example-mac','file:machine:example-mac/.zshrc','.zshrc','');
INSERT INTO watched_unit VALUES('ssh access files','machine:example-mac','file:machine:example-mac/.ssh/config','.ssh/config','');
INSERT INTO watched_unit VALUES('ssh access files','machine:example-mac','file:machine:example-mac/.ssh/authorized_keys','.ssh/authorized_keys','');
INSERT INTO watched_unit VALUES('hooks in the checkout''s .git folder','checkout:machine:example-mac/dev/site','file:machine:example-mac/dev/site/.git/hooks/pre-commit','dev/site/.git/hooks/pre-commit','');
INSERT INTO watched_unit VALUES('programs that launch agents, daemons and login hooks run','machine:example-mac','file:machine:example-mac//Users/example/bin/sync','/Users/example/bin/sync','');
INSERT INTO watched_unit VALUES('programs that launch agents, daemons and login hooks run','machine:example-mac','file:machine:example-mac//Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','/Library/Application Support/ai.nuanu.immunity.core/event-level/immunity-log-cleanup','');
INSERT INTO watched_unit VALUES('programs that launch agents, daemons and login hooks run','machine:example-mac','file:machine:example-mac//usr/bin/eslogger','/usr/bin/eslogger','');
INSERT INTO watched_unit VALUES('launch agents and daemons','machine:example-mac','file:machine:example-mac/Library/LaunchAgents/org.example.helper.plist','Library/LaunchAgents/org.example.helper.plist','');
INSERT INTO watched_unit VALUES('editor tasks set to run when a checkout''s folder is opened','machine:example-mac','file:machine:example-mac/dev/site/.vscode/tasks.json','dev/site/.vscode/tasks.json','');
INSERT INTO watched_unit VALUES('programs that launch agents, daemons and login hooks run','machine:example-mac','file:machine:example-mac//Users/example/.local/bin/helper','/Users/example/.local/bin/helper','');
CREATE TABLE watcher (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    last_read INTEGER NOT NULL   -- when a watcher last read every watched place, UTC seconds
);
INSERT INTO watcher VALUES(1,1791106200);
CREATE TABLE watcher_failed (
    what   TEXT PRIMARY KEY,  -- `read`, `sample`, `resubscribe`, `places`, `events` or `full_check`
    at     INTEGER NOT NULL,  -- when it failed, UTC seconds
    detail TEXT NOT NULL      -- what the failure said
);
INSERT INTO watcher_failed VALUES('sample',1791106210,'invented: the list of processes could not be read');
CREATE TABLE coverage_file (
    coverage INTEGER NOT NULL REFERENCES coverage (id) ON DELETE CASCADE,
    path     TEXT NOT NULL,     -- as the reading's ids name it
    sha256   TEXT NOT NULL,     -- of its bytes as read
    build    TEXT NOT NULL,     -- the build that read them (`unchanged::build`)
    PRIMARY KEY (coverage, path)
) WITHOUT ROWID;
INSERT INTO coverage_file VALUES(183,'dev/site/package-lock.json','c5b0d17615aecc2cb8c598279166baaa50edc8c69efbe9683f82a67d2818531c','be5dbbc50be8e1035780fdc6afb0b7dcb9a45dfe06a972b2a5ccdc2555567368');
PRAGMA writable_schema=ON;
CREATE TABLE IF NOT EXISTS sqlite_sequence(name,seq);
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES('journal',97);
INSERT INTO sqlite_sequence VALUES('event_file',6);
INSERT INTO sqlite_sequence VALUES('event_count',3);
INSERT INTO sqlite_sequence VALUES('rule_line',23);
CREATE VIEW gone_entity AS
    SELECT DISTINCT r.subject AS id FROM assertion r
    WHERE r.layer = 'retracted' AND r.predicate = 'located_on'
      AND NOT EXISTS (SELECT 1 FROM assertion l
                      WHERE l.layer = 'live' AND l.predicate = 'located_on'
                        AND l.subject = r.subject);
CREATE TRIGGER journal_no_update BEFORE UPDATE ON journal
    BEGIN SELECT RAISE(ABORT, 'journal is append-only'); END;
CREATE TRIGGER journal_no_delete BEFORE DELETE ON journal
    BEGIN SELECT RAISE(ABORT, 'journal is append-only'); END;
CREATE INDEX assertion_reading ON assertion (layer, reader, scope, kind);
CREATE INDEX advisory_affects_name ON advisory_affects (ecosystem, normalized);
CREATE INDEX advisory_affects_advisory ON advisory_affects (source, advisory);
CREATE INDEX advisory_held ON advisory (source, gone_at, kind, withdrawn);
CREATE INDEX advisory_newest ON advisory (source, gone_at, modified);
CREATE INDEX advisory_informational ON advisory (kind, withdrawn, gone_at);
CREATE INDEX verdict_named ON verdict (named);
CREATE INDEX verdict_finding ON verdict (finding);
CREATE INDEX verdict_match ON verdict (position, rule);
CREATE UNIQUE INDEX verdict_by_id ON verdict (verdict_id) WHERE verdict_id IS NOT NULL;
CREATE INDEX coverage_reading ON coverage (reader, scope, kind);
CREATE INDEX coverage_latest_of_kind ON coverage (reader, kind);
CREATE INDEX coverage_full ON coverage (reader, scope, kind, completeness, observed_at);
CREATE INDEX coverage_run ON coverage (run_id);
CREATE INDEX coverage_lack_of ON coverage_lack (coverage);
CREATE INDEX coverage_unread_of ON coverage_unread (coverage);
CREATE INDEX assertion_subject ON assertion (subject, predicate);
CREATE INDEX finding_basis_finding ON finding_basis (finding);
CREATE INDEX journal_run ON journal (run_id, entry);
CREATE INDEX journal_entry_seq ON journal (entry, seq);
CREATE INDEX assertion_live_scope ON assertion (scope) WHERE layer = 'live';
CREATE INDEX coverage_scope ON coverage (scope);
CREATE INDEX journal_watched ON journal (seq)
             WHERE reader IN ('watched-places', 'hook-executable')
               AND entry IN ('added', 'changed', 'removed');
CREATE INDEX assertion_live_part ON assertion (subject)
             WHERE layer = 'live' AND predicate = 'part_of';
PRAGMA writable_schema=OFF;
COMMIT;
