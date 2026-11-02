.386
.model flat, c
OPTION DOTNAME

.text$A SEGMENT ALIGN(16) PUBLIC 'CODE'
PUBLIC g_guestpad
g_guestpad LABEL BYTE
	db 04A7000h DUP (0)
.text$A ENDS

END
