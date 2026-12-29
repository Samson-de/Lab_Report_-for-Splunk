Lab Report: Splunk - Exploring SPL
Prepared by Samson · 29 December 2026
Platform: TryHackMe · Room: https://tryhackme.com/room/splunkexploringspl
1. Introduction
I have completed the TryHackMe room Splunk: Exploring SPL. Splunk is a Security Information and Event Management (SIEM) platform used to search, analyse and visualise log data. Its Search Processing Language (SPL) lets an analyst turn thousands of raw events into clear findings.
Through this lab I can now confidently use SPL to search, filter, structure, summarise and enrich logs, and to hunt for unusual activity.
2. Objectives
    • Understand how SPL processes and filters log data.
    • Chain SPL commands together using the pipe symbol.
    • Visualise log data with statistics and charts.
    • Apply SPL to detect anomalies.
Data used: the windowslogs index for the search exercises and the vpnlogs index for anomaly detection, with the time range set to All time.
3. Lab walkthrough
3.1 Starting the lab and opening Splunk
Screenshot 1: Splunk home page with the Search & Reporting app

I started the lab machine, waited for Splunk to load and opened the Search & Reporting app. This is the main workspace for searching and analysing logs. The search bar is where all SPL queries are entered.
3.2 Time picker, search history and data summary
Screenshot 2: Time picker, Search History and Data Summary

The time picker controls which period is searched. Search History keeps earlier queries for reuse. Data Summary lists the available hosts, sources and sourcetypes, which shows what data I am working with before I search it.
3.3 My first search
Screenshot 3: All events in windowslogs, All time 
index = windowslogs


An index is a container that organises data. This search returns every event in the index and gives a starting point for narrowing down.
3.4 Fields sidebar
Screenshot 4: Selected and Interesting Fields, SourceIP has recorded the most amount of events



The sidebar shows Selected Fields and Interesting Fields. The # symbol marks numeric fields and α marks text fields. Clicking a field such as SourceIp shows its most frequent values, which quickly highlights the busiest sources.

3.5 Free-text search
Screenshot 5: Keyword search results


index = windowslogs AccountName != SYSTEM AND AccountName = James
Free-text search finds a keyword anywhere in an event and ignores case. It is useful when I do not yet know which field holds the value.
3.6 Relational operators
Screenshot 6: Excluding the SYSTEM account
index = windowslogs AccountName != SYSTEM


The operators =, !=, <, <=, > and >= compare field values. Here I removed SYSTEM account activity to focus on other accounts.
3.7 Logical operators and order of evaluation
Screenshot 7: Combining conditions
index = windowslogs AccountName != SYSTEM AND AccountName = James


SPL supports NOT, AND, OR and IN, and applies AND automatically between two conditions. In a search, OR is evaluated before AND, so I use parentheses to control grouping. Quotation marks search for an exact phrase.
3.8 Wildcards and CIDR search
Screenshot 8: Matching a range of destination IP addresses
index = windowslogs DestinationIp = 172.*



The * wildcard matches partial values. CIDR notation, such as 172.18.0.0/16, matches a whole subnet and is useful when investigating one network segment.
How many events in the windowslogs index have an EventID field value equal to 4624? 

How many events are observed with the DestinationIp = 172.18.39.6 and DestinationPort = 135? 


Use the query index=windowslogs Hostname=Salena.Adam DestinationIp=172.18.38.5
Which SourceIp returns the highest count? 


3.9 Choosing and renaming fields
Screenshot 9: fields and rename commands
index=windowslogs
| fields EventID User Image Hostname SourceIp
| rename User as Employee

fields keeps or removes fields, and rename gives a field a clearer name. Together they make results easier to read in an incident report.


3.10 Removing duplicates
Screenshot 10: dedup by source IP
index=windowslogs
| fields EventID User Image Hostname SourceIp
| dedup SourceIp

dedup keeps one event for each unique value, so I can list every distinct source IP without repetition.
3.11 Filtering with regular expressions
Screenshot 11: regex filtering for .exe files 
index=windowslogs | regex Image="\.exe$"
regex filters events by text pattern. This query returns events where the Image value ends in .exe.

Try out this query index=windowslogs | regex TargetObject="Manager$".
Which TargetObject field value contains the highest number of results? 

3.12 Building a timeline with table
Screenshot 12: Timeline for one host
index=windowslogs Hostname=Salena.Adam
| table _time Hostname EventID Category
| reverse

table shows only the chosen fields in columns, and reverse flips the order so the earliest event appears first. This helps reconstruct what happened on a host.


3.13 Ordering and limiting results
Screenshot 13: sort and head commands
index=windowslogs
| sort User
| head 20
sort orders results by a field, head returns results from the top, tail returns results from the end and reverse flips the order.


3.14 Correlating events with a subsearch
Screenshot 14: Process events joined with logon events
index = windowslogs EventID = 1
| join LogonId
    [ search index = windowslogs EventID=4624
    | rename TargetLogonId as LogonId
    | fields LogonId LogonType IpAddress ]
| table _time Image User LogonType IpAddress
This links process creation (Sysmon Event ID 1) to the logon that started it (Security Event ID 4624). Subsearches are powerful but can be slow on large data sets.

Use the query below to build a timeline of events.
What password was given to the user A1berto?

index=windowslogs EventID=1
| table _time ParentProcessId ProcessId ParentCommandLine CommandLine
| reverse 


3.15 Top, rare and highlight
Screenshot 15: Most common process images
index=windowslogs | top Image limit=5
top shows the most frequent values and rare shows the least frequent, which may point to unusual activity. highlight marks chosen terms in the raw event view.

3.16 Statistics with stats
Screenshot 16: Event counts by Event ID
index=windowslogs | stats count by EventID | sort EventID
stats calculates counts, sums, averages, minimums and maximums. Here it summarises how often each event type occurs.


3.17 Visualising with chart and timechart
Screenshot 17: Timechart visualisation of process activity
index=windowslogs Image!="" | timechart span=30m count by Image limit=5
chart compares values across categories, while timechart shows change over time. Peaks in the graph show periods that deserve a closer look.

3.18 Enriching data with iplocation, lookup and eval
Screenshot 18: Data enrichment results
index=windowslogs
| eval LogonTypeDesc=case(LogonType==3, "Network Logon", LogonType==5, "Service")
| stats count by LogonType LogonTypeDesc
eval creates or changes fields, iplocation adds geographic details to IP addresses and lookup adds information from an external table such as user roles or risk scores.


3.19 Anomaly detection: unusual login countries
Screenshot 19: Rare user and country pairs
index = vpnlogs
| eventstats count as logins_by_user by user
| eventstats count as logins_by_user_country by user src_country
| eval country_freq=logins_by_user_country/logins_by_user
| where country_freq < 0.1
| table _time user src_ip src_country country_freq
The query calculates how often each user logs in from each country and keeps the rare cases. A rare country can indicate VPN use or a compromised account, so it needs further checking.


3.20 Anomaly detection: unusual login hours
Screenshot 20: Logins outside each user’s normal hours
index = vpnlogs
| eval hour=tonumber(strftime(_time, "%H")) + tonumber(strftime(_time, "%M"))/60
| eventstats avg(hour) as typical_hour stdev(hour) as stdev_hour by user
| eval zscore=abs(hour - typical_hour) / stdev_hour
| where zscore > 3
| sort - zscore
| table _time user src_ip src_country hour typical_hour stdev_hour zscore
The z-score measures how far a login is from the user’s usual time. A score above 3 marks a login worth investigating.


4. Skills gained
Area	What I can now do
Searching	Use keywords, operators, wildcards and CIDR ranges
Filtering	Apply fields, dedup, rename and regex
Structuring	Build tables and timelines, and correlate events
Reporting	Summarise with top, rare, stats, chart and timechart
Enrichment	Use eval, iplocation and lookup
Threat hunting	Detect unusual login countries and hours
5. Conclusion
I have completed the Splunk: Exploring SPL lab. I can now work confidently in Splunk, writing SPL queries that move from raw logs to useful security findings. I plan to build on these skills through further SIEM investigation rooms such as Benign, PS Eclipse and Conti.
6. Proof of completion
Screenshot: TryHackMe room showing 100% completion and my username

