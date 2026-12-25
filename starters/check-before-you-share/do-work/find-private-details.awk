# Finds what a person may not want to send along with a text: email addresses, card numbers, bank accounts (IBAN), phone
# numbers, passwords and keys. Each is shown by its line and only in part, so this answer can be shared itself.
#
# Card numbers and bank accounts are checked by their own check digits, so an order number is seldom taken for one.
# It knows common shapes only, and says so: a name or a street is not found.
#
# Plain POSIX awk with no intervals or character classes, so the awk of every Mac and Linux reads it the same way.

{
    rest = $0
    while (match(rest, /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/)) {
        found = substr(rest, RSTART, RLENGTH)
        tell("email address", substr(found, 1, 1) "..." substr(found, index(found, "@")))
        # What was found is taken out, so its digits are not read again as a phone number.
        rest = substr(rest, 1, RSTART - 1) " | " substr(rest, RSTART + RLENGTH)
    }

    if (match(tolower(rest), /(password|passcode|passwort|pin|api key|api_key|apikey|secret|token)[a-z ]*[:=][ \t]*[^ \t]+/)) {
        found = substr(rest, RSTART, RLENGTH)
        sub(/[:=].*$/, "", found)
        tell("password or key", "after \"" found "\"")
        rest = substr(rest, 1, RSTART - 1) " | " substr(rest, RSTART + RLENGTH)
    }
    if (rest ~ /BEGIN [A-Z ]*PRIVATE KEY/) tell("password or key", "a private key starts here")

    left = rest
    while (match(left, /[A-Z][A-Z][0-9][0-9][ A-Z0-9]+/)) {
        found = substr(left, RSTART, RLENGTH)
        from = RSTART; size = RLENGTH
        account = iban(found)
        if (account == "") { left = substr(left, from + 2); continue }
        tell("bank account", substr(account, 1, 2) "... ends in " substr(account, length(account) - 3))
        at = index(rest, found)
        rest = substr(rest, 1, at - 1) " | " substr(rest, at + size)
        left = substr(left, from + size)
    }

    while (match(rest, /[+(]?[0-9][0-9 ().-]*[0-9]/)) {
        found = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        digits = found
        gsub(/[^0-9]/, "", digits)
        many = length(digits)
        if (many >= 13 && many <= 19 && check_digit(digits)) tell("card number", "ends in " substr(digits, many - 3))
        else if (many >= 9 && many <= 15 && found ~ /[+ ().-]/ && !a_date(found) && !an_address(found)) tell("phone number", "ends in " substr(digits, many - 1))
    }
}

END {
    if (!told) print "Nothing found in " NR (NR == 1 ? " line." : " lines.")
    else {
        print told (told == 1 ? " thing" : " things") " to look at in " NR (NR == 1 ? " line:" : " lines:")
        print ""
        for (i = 1; i <= told; i++) print line[i]
    }
    print ""
    print "This looks for emails, card numbers, bank accounts, phone numbers, passwords and keys."
    print "It can miss some, and it doesn't look for names or street addresses."
}

function tell(what, part) { line[++told] = sprintf("  line %-4d %-16s %s", NR, what, part) }

# The Luhn check every payment card passes.
function check_digit(digits,   i, d, sum, twice) {
    if (digits ~ /^0+$/) return 0
    for (i = length(digits); i >= 1; i--) {
        d = substr(digits, i, 1) + 0
        if (twice) { d *= 2; if (d > 9) d -= 9 }
        sum += d
        twice = !twice
    }
    return sum % 10 == 0
}

# The bank account `text` starts with, without its spaces, when its two check digits hold; else nothing. What follows it on
# the line may be read into `text`, so each shorter start is tried too.
function iban(text,   n, moved, i, ch, value, left_over) {
    gsub(/ /, "", text)
    for (n = length(text) < 34 ? length(text) : 34; n >= 15; n--) {
        moved = substr(text, 5, n - 4) substr(text, 1, 4)
        left_over = 0
        for (i = 1; i <= n; i++) {
            ch = substr(moved, i, 1)
            value = index("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
            left_over = value ? (left_over * 100 + value + 9) % 97 : (left_over * 10 + ch) % 97
        }
        if (left_over == 1) return substr(text, 1, n)
    }
    return ""
}

function a_date(text) { return text ~ /^[0-9][0-9][0-9][0-9][.-][0-9][0-9]?[.-][0-9][0-9]?/ || text ~ /^[0-9][0-9]?[.-][0-9][0-9]?[.-][0-9][0-9][0-9][0-9]( |$)/ }

# Four short numbers with dots between them are a computer's address.
function an_address(text) { return text ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ }
