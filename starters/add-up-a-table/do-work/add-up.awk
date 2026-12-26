# Reads one table (CSV, or split by semicolons or tabs) and says in plain words what it adds up to.
#
# It works out by itself which column holds the money, which holds the dates and which holds the names, and says which it
# used. Commas, quotes and line breaks inside a quoted cell are read as part of the cell. What it can't tell for sure it
# says, and never guesses: dates that could be day first or month first, and amounts in more than one currency.
#
# Plain POSIX awk with no intervals or character classes, so the awk of every Mac and Linux reads it the same way.

BEGIN { records = 0; open_cell = 0 }

{
    sub(/\r$/, "")
    if (NR == 1) sub(/^\357\273\277/, "")
    pending = open_cell ? pending "\n" $0 : $0
    marks = gsub(/"/, "\"", pending)
    open_cell = marks % 2
    if (!open_cell) {
        if (pending ~ /[^ \t,;"]/) record[++records] = pending; else gap[records + 1] = 1
        pending = ""
    }
}

END {
    if (open_cell) stop("A quote is opened and never closed, so the end of the table can't be read.")
    keep_the_largest_table()
    if (records < 2) stop("There is no table here: it needs a first line with the column names and at least one row.")
    mark = splitter(record[1])
    columns = cells(record[1], head)
    if (columns < 2) stop("There is only one column here. A table needs its columns split by commas, semicolons or tabs.")
    for (r = 2; r <= records; r++) {
        n = cells(record[r], one)
        for (c = 1; c <= columns; c++) cell[r, c] = c <= n ? one[c] : ""
        for (c = columns + 1; c <= n; c++) if (one[c] != "") { longer++; break }
    }
    last = records
    for (c = 1; c <= columns; c++) if (tolower(cell[last, c]) ~ /^(grand |sub)?total:?$/) { last--; footer = 1; break }
    if (last < 2) stop("There are no rows here, only a total.")

    money = money_column()
    if (!money) stop("No column here holds amounts, so there is nothing to add up.")
    decimal_comma = comma_is_decimal(money) || (out_at && comma_is_decimal(out_at))
    kind_at = kind_column()
    when = date_column()
    who = name_column()

    file = FILENAME
    sub(/^.*\//, "", file)
    print file ": " (last - 1) (last == 2 ? " row." : " rows.")

    currency = currency_column()
    for (r = 2; r <= last; r++) {
        amount[r] = amount_of(r)
        if (!is_number) { unread++; read[r] = 0; continue }
        read[r] = 1
        counted++
        if (currency) {
            in_currency[cell[r, currency]] += amount[r]
            if (!(cell[r, currency] in seen_currency)) { seen_currency[cell[r, currency]] = 1; order[++currencies] = cell[r, currency] }
        }
    }
    if (currencies > 1) {
        print "It holds more than one currency, so one sum would be wrong. The \"" head[money] "\" column, by currency:"
        print ""
        for (i = 1; i <= currencies; i++) print right(shown(in_currency[order[i]])) "  " (order[i] == "" ? "(none given)" : order[i])
        notes()
        exit
    }
    unit = currencies == 1 && order[1] != "" ? " " order[1] : ""

    for (r = 2; r <= last; r++) {
        if (!read[r]) continue
        sum += amount[r]
        if (amount[r] > 0) came_in += amount[r]; else went_out += amount[r]
        size = amount[r] < 0 ? -amount[r] : amount[r]
        if (!largest || size > biggest) { biggest = size; largest = r }
        if (when) { m = month(cell[r, when]); add_to(1, m == "" ? "(no date)" : m, amount[r]) }
        if (who) add_to(2, cell[r, who] == "" ? "(no name)" : cell[r, who], amount[r])
    }
    print "Sum of \"" head[money] "\"" (out_at ? " less \"" head[out_at] "\"" : kind_at ? ", less where \"" head[kind_at] "\" says " out_word : "") ": " shown(sum) unit
    if (came_in > 0 && went_out < 0) print (out_at || kind_at ? "In: " : "Plus: ") shown(came_in) unit (out_at || kind_at ? ". Out: " : ". Minus: ") shown(went_out) unit "."
    about = ""
    if (when) about = cell[largest, when]
    if (who && cell[largest, who] != "") about = about (about == "" ? "" : ", ") cell[largest, who]
    gsub(/\n/, " ", about)
    print "Largest: " shown(amount[largest]) unit (about == "" ? "" : " (" about ")")
    if (when) print_groups(1, "By month:", 1, 36)
    if (who) print_groups(2, "By " tolower(head[who]) ", largest first:", 0, 10)
    notes()
}

function stop(why) { print why; failed = 1; exit 1 }

function notes() {
    if (unread || longer || footer || unsure_dates || others) print ""
    if (others) print "The file holds more than one table. This is the largest."
    if (footer) print "The last line is a total already, so it isn't counted."
    if (unread) print unread (unread == 1 ? " row has no amount that can be read, and isn't in the sum." : " rows have no amount that can be read, and aren't in the sum.")
    if (longer) print longer (longer == 1 ? " row has" : " rows have") " more cells than the first line; the extra cells are left out."
    if (unsure_dates) print "The dates could be day first or month first, so there are no totals by month."
}

# Banks write lines about the account above the table, or a short table of totals. A table begins at the first line, or where a
# line of words only, after an empty line or among the first lines and wider than the one before, stands right above a line with an
# amount or a date. The one with the most lines is kept, and a second one of three lines or more is told.
function keep_the_largest_table(   r, n, before, starts, start, i, size, most, first) {
    for (r = 1; r <= records; r++) {
        if (r > 15 && !gap[r]) continue
        mark = splitter(record[r])
        n = cells(record[r], one)
        if (r == 1 || ((gap[r] || n > before) && heads_a_table(r, n))) start[++starts] = r
        before = n
    }
    start[starts + 1] = records + 1
    for (i = 1; i <= starts; i++) if (start[i + 1] - start[i] >= most) { most = start[i + 1] - start[i]; first = start[i] }
    for (i = 1; i <= starts; i++) if (start[i] != first && start[i + 1] - start[i] > 2 && (start[i] > 1 || heads_a_table(1, 2))) others = 1
    for (r = 1; r <= most; r++) record[r] = record[first + r - 1]
    records = most
}

function heads_a_table(r, n,   c, filled) {
    if (n < 2 || r == records || gap[r + 1]) return 0
    mark = splitter(record[r])
    n = cells(record[r], one)
    for (c = 1; c <= n; c++) if (one[c] != "") { filled++; if (amount_or_date(one[c])) return 0 }
    if (filled < 2) return 0
    n = cells(record[r + 1], one)
    for (c = 1; c <= n; c++) if (amount_or_date(one[c])) return 1
    return 0
}

function amount_or_date(text) { number(text); return is_number || day_or_month_first(text) || month(text) != "" }

# The mark between cells: the one the first line holds most of, outside quotes.
function splitter(line,   i, ch, quoted, count, best) {
    for (i = 1; i <= length(line); i++) {
        ch = substr(line, i, 1)
        if (ch == "\"") quoted = !quoted
        else if (!quoted && (ch == "," || ch == ";" || ch == "\t")) count[ch]++
    }
    best = ","
    if (count[";"] > count[best]) best = ";"
    if (count["\t"] > count[best]) best = "\t"
    return best
}

# The cells of one line into `out`; answers how many. Two quotes inside a quoted cell are one quote.
function cells(line, out,   i, ch, n, text, quoted, size) {
    n = 0; text = ""; quoted = 0; size = length(line)
    for (i = 1; i <= size; i++) {
        ch = substr(line, i, 1)
        if (quoted) {
            if (ch != "\"") text = text ch
            else if (substr(line, i + 1, 1) == "\"") { text = text "\""; i++ }
            else quoted = 0
        } else if (ch == "\"") quoted = 1
        else if (ch == mark) { out[++n] = trimmed(text); text = "" }
        else text = text ch
    }
    out[++n] = trimmed(text)
    return n
}

function trimmed(text) { sub(/^[ \t\n]+/, "", text); sub(/[ \t\n]+$/, "", text); return text }

# The amount a cell holds. Sets is_number. Reads $1,234.50 and 1.234,50 and (12.00) and 12.00- and 12.50 EUR.
function number(text,   minus) {
    is_number = 0
    minus = 0
    if (text ~ /^\(.*\)$/) { minus = 1; text = substr(text, 2, length(text) - 2) }
    gsub(/\342\210\222/, "-", text)
    gsub(/\342\202\254|\302\243|\302\245|\302\240|\342\200\257|[$ ']/, "", text)
    sub(/^[A-Z][A-Z][A-Z]/, "", text)
    sub(/[A-Z][A-Z][A-Z]$/, "", text)
    if (text ~ /-$/) { minus = 1; sub(/-$/, "", text) }
    if (text ~ /^-/) { minus = 1; sub(/^-/, "", text) }
    sub(/^\+/, "", text)
    if (decimal_comma) { gsub(/\./, "", text); sub(/,/, ".", text) } else gsub(/,/, "", text)
    if (text !~ /^[0-9]+(\.[0-9]*)?$/ && text !~ /^\.[0-9]+$/) return 0
    is_number = 1
    return minus ? -text : text + 0
}

# Whether a column writes 12,50 and never 12.50.
function comma_is_decimal(c,   r, comma, point) {
    for (r = 2; r <= last; r++) {
        if (cell[r, c] ~ /,[0-9][0-9]?[^0-9.,]*$/) comma++
        if (cell[r, c] ~ /\.[0-9][0-9]?[^0-9.,]*$/) point++
    }
    return comma > 0 && point == 0
}

function money_column(   words, n, i, c, r, filled, good, best, share) {
    n = split("total amount sum betrag montant importe value price cost paid", words, " ")
    for (c = 1; c <= columns; c++) {
        filled = good = 0
        decimal_comma = comma_is_decimal(c)
        for (r = 2; r <= last; r++) if (cell[r, c] != "") { filled++; number(cell[r, c]); good += is_number }
        share[c] = filled ? good / filled : 0
    }
    if (c = in_beside_out(share)) return c
    for (i = 1; i <= n; i++) for (c = 1; c <= columns; c++) if (index(tolower(head[c]), words[i]) && share[c] > 0.5) return c
    # No name says so: the last column of numbers that isn't an id, a count or a year.
    for (c = columns; c >= 1; c--) if (share[c] > 0.9 && tolower(head[c]) !~ /(^|[^a-z])(id|no|nr|number|code|zip|phone|year|quantity|qty|count|balance)([^a-z]|$)/) return c
    return 0
}

# Many banks write what went out and what came in into two columns. Answers the one for what came in and keeps the other in
# out_at, but only when no row fills both: then they are the two sides of one amount.
function in_beside_out(share,   c, r, name, out, came) {
    for (c = 1; c <= columns; c++) {
        name = tolower(head[c])
        out = name ~ /d..?bit|withdraw|(money|paid) out|soll|lastschrift|ausgang|cargo|debe/
        came = name ~ /cr..?dit|deposit|(money|paid) in|haben|gutschrift|eingang|abono|haber/
        if (out == came || (share[c] <= 0.5 && !empty(c))) continue
        if (out && !out_at) out_at = c
        if (came && !came_at) came_at = c
    }
    if (out_at && came_at && !(empty(out_at) && empty(came_at))) {
        decimal_comma = comma_is_decimal(came_at) || comma_is_decimal(out_at)
        for (r = 2; r <= last; r++) {
            if (number(cell[r, out_at]) && number(cell[r, came_at])) { out_at = 0; return 0 }
            if (number(cell[r, out_at]) > 0) out_is_plain = 1
        }
        return came_at
    }
    out_at = 0
    return 0
}

function empty(c,   r) { for (r = 2; r <= last; r++) if (cell[r, c] != "") return 0; return 1 }

# Other banks write every amount without a minus and say debit or credit beside it. Answers that column.
function kind_column(   c, r, name, outs, ins) {
    if (out_at) return 0
    for (r = 2; r <= last; r++) if (number(cell[r, money]) < 0) return 0
    for (c = 1; c <= columns; c++) {
        outs = ins = 0
        for (r = 2; r <= last; r++) {
            name = tolower(cell[r, c])
            if (name ~ /^(debit|dr|d|soll|s)$/) { outs++; out_word = cell[r, c] }
            else if (name ~ /^(credit|cr|c|haben|h)$/) ins++
            else break
        }
        if (r > last && outs && ins) return c
    }
    return 0
}

# What one row adds: less than nothing for money that went out. Sets is_number.
function amount_of(r,   out, readable) {
    if (kind_at) return tolower(cell[r, kind_at]) == tolower(out_word) ? -number(cell[r, money]) : number(cell[r, money])
    if (!out_at) return number(cell[r, money])
    out = number(cell[r, out_at])
    readable = is_number
    if (out) return out_is_plain ? -out : out
    out = number(cell[r, money])
    if (readable) is_number = 1
    return out
}

function currency_column(   c) {
    for (c = 1; c <= columns; c++) if (tolower(head[c]) ~ /^(currency|ccy|currency code)$/) return c
    return 0
}

function date_column(   c, r, filled, good) {
    for (c = 1; c <= columns; c++) {
        if (c == money || c == out_at) continue
        filled = good = 0
        order_of_dates(c)
        for (r = 2; r <= last; r++) if (cell[r, c] != "") { filled++; if (month(cell[r, c]) != "") good++ }
        if (filled && good / filled > 0.8) return c
        if (filled && both_ways && both_ways / filled > 0.8) { unsure_dates = 1; return 0 }
    }
    return 0
}

# Which of the first two numbers of 03/04/2026 is the month in this column; 0 when no row settles it. With dots, 03.04.2026,
# the day comes first everywhere. 26/03/04 may begin with its year, so there only a day in the middle settles it.
function order_of_dates(c,   r, part, dots) {
    month_at = both_ways = dots = 0
    for (r = 2; r <= last; r++) {
        if (!day_or_month_first(cell[r, c])) continue
        both_ways++
        split(cell[r, c], part, /[\/.-]/)
        if (cell[r, c] ~ /^[0-9]+\./) dots = 1
        if (part[2] + 0 > 12) month_at = 1
        else if (part[1] + 0 > 12 && part[3] ~ /^[0-9][0-9][0-9][0-9]/) month_at = 2
    }
    if (dots && !month_at) month_at = 2
}

function day_or_month_first(text) {
    return text ~ /^[0-9][0-9]?[\/.-][0-9][0-9]?[\/.-][0-9][0-9][0-9][0-9]/ || text ~ /^[0-9][0-9]?[\/.][0-9][0-9]?[\/.][0-9][0-9]([^0-9]|$)/
}

# The month of a date as 2026-03, or nothing.
function month(text,   part, m, y) {
    if (text ~ /^[0-9][0-9][0-9][0-9][\/.-][0-9][0-9]?([\/.-]|$)/) {
        split(text, part, /[\/.-]/)
        m = part[2] + 0; y = part[1]
    } else if (text ~ /^(19|20)[0-9][0-9][01][0-9][0-3][0-9]$/) {
        m = substr(text, 5, 2) + 0; y = substr(text, 1, 4)
    } else if (day_or_month_first(text)) {
        if (!month_at) return ""
        split(text, part, /[\/.-]/)
        m = part[month_at] + 0; y = substr(part[3], 1, 4)
        if (y !~ /^[0-9][0-9][0-9][0-9]$/) y = "20" substr(y, 1, 2)
    } else if (match(tolower(text), /(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)/)) {
        m = (index("janfebmaraprmayjunjulaugsepoctnovdec", substr(tolower(text), RSTART, 3)) + 2) / 3
        if (!match(text, /[0-9][0-9][0-9][0-9]/)) return ""
        y = substr(text, RSTART, 4)
    } else return ""
    if (m < 1 || m > 12) return ""
    return y "-" (m < 10 ? "0" : "") m
}

function name_column(   words, n, i, c, r, seen, different, filled) {
    n = split("category kategorie merchant payee partner nstigter empf customer client shop store name libell product item description", words, " ")
    for (i = 1; i <= n; i++) for (c = 1; c <= columns; c++) if (c != money && c != when && c != kind_at && index(tolower(head[c]), words[i]) && (last == 2 || varies(c))) return c
    # No name says so: the first column of words in which some come back.
    for (c = 1; c <= columns; c++) {
        if (c == money || c == when || c == kind_at) continue
        different = filled = 0
        split("", seen)
        for (r = 2; r <= last; r++) if (cell[r, c] ~ /[A-Za-z\200-\377]/) { filled++; if (!(cell[r, c] in seen)) { seen[cell[r, c]] = 1; different++ } }
        if (filled > (last - 1) / 2 && different > 1 && different < filled) return c
    }
    return 0
}

function varies(c,   r) { for (r = 3; r <= last; r++) if (cell[r, c] != cell[2, c]) return 1; return 0 }

function add_to(list, name, value) {
    gsub(/\n/, " ", name)
    if (!((list, name) in total)) label[list, ++labels[list]] = name
    total[list, name] += value
}

# One list of totals: by its own name (months), or the largest first; at most `most` lines.
function print_groups(list, title, by_name, most,   i, j, at, swap, n, a, b, rest) {
    n = labels[list]
    for (i = 1; i <= n && i <= most; i++) {
        at = i
        for (j = i + 1; j <= n; j++) {
            a = label[list, j]; b = label[list, at]
            if (by_name ? a < b : absolute(total[list, a]) > absolute(total[list, b])) at = j
        }
        swap = label[list, i]; label[list, i] = label[list, at]; label[list, at] = swap
    }
    print ""
    print title
    for (i = 1; i <= n; i++) if (i <= most) print right(shown(total[list, label[list, i]])) "  " label[list, i]; else rest += total[list, label[list, i]]
    if (n > most) print right(shown(rest)) "  " (n - most) " more"
}

function absolute(value) { return value < 0 ? -value : value }

function right(text) { return sprintf("%14s", text) }

# 1234.5 as 1,234.50
function shown(value,   text, whole, part, minus) {
    text = sprintf("%.2f", value)
    minus = ""
    if (text ~ /^-/) { minus = "-"; text = substr(text, 2) }
    if (text == "0.00") minus = ""
    part = substr(text, length(text) - 2)
    whole = substr(text, 1, length(text) - 3)
    text = ""
    while (length(whole) > 3) { text = "," substr(whole, length(whole) - 2) text; whole = substr(whole, 1, length(whole) - 3) }
    return minus whole text part
}
