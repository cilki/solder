/*
 * An assert the way systemd's `option_parse` has one: `check` calls the
 * library's own exported `die`, which only ends in `abort`, through its PLT,
 * and the compiler, knowing `die` never returns, put code only the other
 * branch reaches straight after the call. That code completes the page the
 * branch brings in x20 and which the call's path has already lost. See
 * test/README.md for how it is built.
 */
	.text

	.globl	die
	.type	die, %function
die:
	.cfi_startproc
	stp	x29, x30, [sp, #-16]!
	bl	puts
	bl	abort
	.cfi_endproc
	.size	die, . - die

	.globl	check
	.type	check, %function
check:
	.cfi_startproc
	stp	x29, x30, [sp, #-32]!
	str	x20, [sp, #16]
	cbz	x0, .Lfail
	adrp	x20, value
	b	.Lread
.Lfail:
	bl	die
.Lread:
	ldr	w0, [x20, #:lo12:value]
	ldr	x20, [sp, #16]
	ldp	x29, x30, [sp], #32
	ret
	.cfi_endproc
	.size	check, . - check

	.section .rodata
	.balign	4
	.type	value, %object
value:
	.word	7
	.size	value, . - value

	.section .note.GNU-stack, "", %progbits
