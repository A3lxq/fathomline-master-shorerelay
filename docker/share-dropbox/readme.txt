Maintenance Ticket Dropbox
==========================
Drop a *.ticket file in queue/ to ask the File-Check Validator to
confirm a path exists before a maintenance job runs. The validator
polls this queue every few seconds, running as FATHOMLINE\svc_filecheck.

Ticket format (plain text, one line):
    PATH: \\<host>[:<port>]\<share>\<file>

The validator opens whatever UNC path you give it. Processed tickets
move to processed/, and processed/confirmation.txt gets updated with
the result of the most recent run.

flag4=FLAG4_PLACEHOLDER
