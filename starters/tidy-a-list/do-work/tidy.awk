# Tidies a list with one thing on each line: takes out empty lines and repeats, and sorts what is left.
# Two lines are the same when they differ only in capitals or in the spaces around and between their words; the first is kept.
# The list goes to the answer. What was taken out is said beside it, so the answer holds the list alone.

{
    sub(/\r$/, "")
    if (NR == 1) sub(/^\357\273\277/, "")
    gsub(/[ \t]+/, " ")
    sub(/^ /, "")
    sub(/ $/, "")
    if ($0 == "") { empty++; next }
    same = tolower($0)
    if (same in kept) { repeats++; again[same]++; next }
    kept[same] = $0
    left++
    print | "sort -f"
}

END {
    close("sort -f")
    said = NR (NR == 1 ? " line" : " lines") " read, " left + 0 " kept."
    if (repeats) said = said " " repeats (repeats == 1 ? " repeat" : " repeats") " taken out."
    if (empty) said = said " " empty " empty."
    print said > "/dev/stderr"
}
