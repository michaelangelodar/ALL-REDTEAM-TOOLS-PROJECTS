#!/bin/bash

# ==========================================
#   CAT Simple — Run any .py from a menu
#   (presentation upgrade — logic unchanged)
# ==========================================

# Colors + styles
ESC=$(printf '\033')
CYAN="${ESC}[0;36m"
GREEN="${ESC}[0;32m"
YELLOW="${ESC}[1;33m"
RED="${ESC}[0;31m"
MAGENTA="${ESC}[0;35m"
BLUE="${ESC}[0;34m"
WHITE="${ESC}[1;37m"
DIM="${ESC}[2m"
BOLD="${ESC}[1m"
ITALIC="${ESC}[3m"
UNDER="${ESC}[4m"
BG_BLUE="${ESC}[44m"
BG_DARK="${ESC}[48;5;236m"
NC="${ESC}[0m"

# Detect python (unchanged)
if command -v python3 &>/dev/null; then
    PYTHON_CMD="python3"
elif command -v python &>/dev/null; then
    PYTHON_CMD="python"
else
    echo "Python not found!"
    exit 1
fi

# ─── terminal helpers ───
term_width() {
    local w
    w=$(tput cols 2>/dev/null || echo 100)
    [ -z "$w" ] && w=100
    echo "$w"
}

repeat_char() {
    local ch="$1" n="$2" out=""
    for ((i=0;i<n;i++)); do out+="$ch"; done
    printf '%s' "$out"
}

center() {
    local text="$1" width="$2" len pad
    # strip ANSI for length calc
    len=$(printf '%s' "$text" | sed 's/\x1b\[[0-9;]*m//g' | wc -c)
    len=$((len-1))
    pad=$(( (width - len) / 2 ))
    [ "$pad" -lt 0 ] && pad=0
    printf '%*s%s\n' "$pad" "" "$text"
}

# ─── animated banner (one-shot ~450ms) ───
animate_banner() {
    local width; width=$(term_width)
    local line1="C A T   M E N U"
    local line2="Python Runner"
    printf "\n"
    # sweep effect
    for i in $(seq 1 8); do
        printf "\r  ${DIM}${CYAN}%s${NC}" "$(repeat_char '─' $((i*4)))"
        sleep 0.02
    done
    printf "\r%*s\r" "$width" ""
    printf "  ${CYAN}${BOLD}╔══════════════════════════════════════════╗${NC}\n"
    printf "  ${CYAN}${BOLD}║${NC}                                          ${CYAN}${BOLD}║${NC}\n"
    printf "  ${CYAN}${BOLD}║${NC}     ${WHITE}${BOLD}%s${NC}                      ${CYAN}${BOLD}║${NC}\n" "$line1"
    printf "  ${CYAN}${BOLD}║${NC}     ${DIM}%s${NC}                        ${CYAN}${BOLD}║${NC}\n" "$line2"
    printf "  ${CYAN}${BOLD}║${NC}                                          ${CYAN}${BOLD}║${NC}\n"
    printf "  ${CYAN}${BOLD}╚══════════════════════════════════════════╝${NC}\n"
}

# ─── animated "running" transition ───
spinner() {
    local label="$1"
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    for i in "${frames[@]}"; do
        printf "\r  ${GREEN}${i}${NC}  ${BOLD}%s${NC}   " "$label"
        sleep 0.05
    done
    printf "\r  ${GREEN}▸${NC}  ${BOLD}%s${NC}\n\n" "$label"
}

# ─── draw the file grid ───
draw_grid() {
    local files=("$@")
    local n=${#files[@]}
    local width; width=$(term_width)

    # decide columns: 1 if narrow, else 2 or 3
    local cols
    if [ "$width" -lt 60 ]; then cols=1
    elif [ "$width" -lt 100 ]; then cols=2
    else cols=3
    fi

    # dynamic cell width — each cell holds "<num>)  <name>"
    local cell_w=$(( (width - 6) / cols ))
    [ "$cell_w" -lt 20 ] && cell_w=20

    echo ""
    printf "  ${DIM}┌─ Scripts %s┐${NC}\n" "$(repeat_char '─' $((width - 14)))"

    local i=0
    while [ "$i" -lt "$n" ]; do
        # build one row of cells
        local row="  "
        for ((c=0; c<cols; c++)); do
            local idx=$((i + c))
            if [ "$idx" -ge "$n" ]; then
                # pad empty cell
                row+="$(printf '%*s' $cell_w '')"
                continue
            fi
            local num=$((idx + 1))
            local name="${files[$idx]}"
            # truncate if too long
            local max_name=$(( cell_w - 6 ))
            if [ "${#name}" -gt "$max_name" ]; then
                name="${name:0:$((max_name-1))}…"
            fi
            # color-code by extension hint
            local tag_color="$CYAN"
            case "$name" in
                *vuln*|*scan*|*pwn*|*attack*|*exploit*) tag_color="$RED" ;;
                *recon*|*osint*|*enum*)                  tag_color="$YELLOW" ;;
                *util*|*helper*|*tool*)                  tag_color="$GREEN" ;;
            esac
            # visible length of "NN) name" (approx) for padding
            local visible=$(( 3 + ${#name} ))
            local pad=$(( cell_w - visible ))
            [ "$pad" -lt 1 ] && pad=1
            row+="${tag_color}${BOLD}$(printf '%2d' "$num"))${NC} ${WHITE}${name}${NC}"
            row+="$(printf '%*s' $pad '')"
        done
        printf "%s\n" "$row"
        i=$((i + cols))
    done

    printf "  ${DIM}└%s┘${NC}\n" "$(repeat_char '─' $((width - 4)))"
}

# ─── status footer ───
draw_footer() {
    local pycmd="$1"
    local width; width=$(term_width)
    local status="${DIM}python: ${GREEN}${pycmd}${NC}${DIM}  ·  $(date '+%H:%M:%S')${NC}"
    printf "\n  ${DIM}%s${NC}\n" "$(repeat_char '─' $((width - 4)))"
    printf "  ${status}\n"
    printf "  ${DIM}%s${NC}\n\n" "$(repeat_char '─' $((width - 4)))"
}

# ─── main loop (logic unchanged) ───
while true; do
    clear
    animate_banner

    # Detect all .py files (unchanged)
    mapfile -t py_files < <(ls *.py 2>/dev/null)

    if [ ${#py_files[@]} -eq 0 ]; then
        echo ""
        printf "  ${RED}No .py files found in this folder.${NC}\n"
        echo ""
        printf "  ${DIM}0) Exit${NC}\n"
        echo ""
        printf "  ${DIM}Choice [0]: ${NC}"
        read choice
    else
        # count badge
        printf "  ${DIM}%d script(s) found${NC}\n" "${#py_files[@]}"
        draw_grid "${py_files[@]}"
        echo ""
        printf "  ${DIM} 0)${NC} ${RED}Exit${NC}     ${DIM}q) Quit${NC}\n"
        echo ""
        printf "  ${CYAN}${BOLD}Choice${NC} ${DIM}▸${NC} "
        read choice
    fi

    # Exit (unchanged, plus q alias)
    if [ "$choice" = "0" ] || [ "$choice" = "q" ]; then
        clear
        printf "\n  ${GREEN}${BOLD}Bye.${NC}\n\n"
        exit 0
    fi

    # Run selected (unchanged logic, richer transition)
    if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "${#py_files[@]}" ]; then
        file="${py_files[$((choice-1))]}"
        clear
        spinner "Running: $file"
        $PYTHON_CMD "$file"
        echo ""
        printf "  ${DIM}─────────────────────────────────────${NC}\n"
        printf "  ${DIM}Press ${WHITE}Enter${NC}${DIM} to return to menu...${NC}"
        read
    else
        printf "\n  ${RED}Invalid choice.${NC}\n"
        sleep 1
    fi
done
