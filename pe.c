#include <stdio.h>
#include <windows.h>

#include "pe.h"

#include "winhelpers.h"
#include "utils.h"

#define MAKE_data_directory(Bits) \
static IMAGE_DATA_DIRECTORY data_directory##Bits(const struct nthdrs *self, size_t index) \
{ \
	const IMAGE_NT_HEADERS##Bits *hdr = &self->hdr.as_##Bits; \
	if (index > hdr->OptionalHeader.NumberOfRvaAndSizes) \
		errx(1, "Index over OptionalHeader.NumberOfRvaAndSizes (%" PRIu(size_t) ")", \
		     index); \
	return hdr->OptionalHeader.DataDirectory[index]; \
}

#define MAKE_for_each_import_lookup_table_entry(Bits) \
static void for_each_import_lookup_table_entry##Bits(const struct nthdrs *nthdrs, \
						     const IMAGE_IMPORT_DESCRIPTOR *desc, \
						     void (*cb)(const struct nthdrs *nthdrs, \
								const IMAGE_IMPORT_DESCRIPTOR *desc, \
								SIZE_T index, \
								uintptr_t value, \
								void *data), \
						     void *data) \
{ \
	IMAGE_DATA_DIRECTORY dir_ent_import = get_import_dir(nthdrs); \
	IMAGE_THUNK_DATA##Bits *ilt = nthdrs->lpBaseOfDll + desc->OriginalFirstThunk; \
	IMAGE_THUNK_DATA##Bits *end = nthdrs->lpBaseOfDll + dir_ent_import.VirtualAddress + \
					dir_ent_import.Size; \
\
	for (SIZE_T j = 0; &ilt[j] < end; j++) { \
		IMAGE_THUNK_DATA##Bits entry; \
		if (!ReadProcessMemoryCheck(nthdrs->hProcess, &ilt[j], &entry)) \
			errw(1, "%s: ReadProcessMemory(ILT[%" PRIu(size_t) "])", \
			     __func__, j); \
\
		if (!memchr_inv(&entry, 0, sizeof(entry))) \
			return; \
\
		cb(nthdrs, desc, j, entry.u1.Ordinal, data); \
	} \
}

#define MAKE_set_iat_entry(Bits) \
static void set_iat_entry##Bits(const struct nthdrs *nthdrs, \
				const IMAGE_IMPORT_DESCRIPTOR *descriptor, \
				size_t index, uintptr_t value) \
{ \
	HANDLE hProcess = nthdrs->hProcess; \
	void *lpBaseOfDll = nthdrs->lpBaseOfDll; \
	/* TODO: Validate index */ \
	IMAGE_THUNK_DATA##Bits data = { .u1.Ordinal = value }; \
	IMAGE_THUNK_DATA##Bits *iat = lpBaseOfDll + descriptor->FirstThunk; \
\
	WriteProcessMemoryForce(hProcess, &iat[index], &data, sizeof(iat[index])); \
}

MAKE_data_directory(32)
MAKE_for_each_import_lookup_table_entry(32)
MAKE_set_iat_entry(32)
#if defined(__x86_64__)
MAKE_data_directory(64)
MAKE_for_each_import_lookup_table_entry(64)
MAKE_set_iat_entry(64)
#endif

#if defined(__x86_64__)
static int is_nthdr64(const struct nthdrs *nthdrs)
{
	return nthdrs->hdr.as_64.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
}

#define DISPATCH(Func, Nthdrs, ...) (is_nthdr64(Nthdrs) ? Func##64(Nthdrs, __VA_ARGS__) : Func##32(Nthdrs, __VA_ARGS__))
#else
#define DISPATCH(Func, Nthdrs, ...) Func##32(Nthdrs, __VA_ARGS__)
#endif

struct nthdrs *new_nthdrs(HANDLE hProcess, void *lpBaseOfDll)
{
	IMAGE_DOS_HEADER dos;
	if (!ReadProcessMemoryCheck(hProcess, lpBaseOfDll, &dos))
		errw(1, "ReadProcessMemory(dos)");

	if (dos.e_magic != IMAGE_DOS_SIGNATURE)
		errx(1, "dos.e_magic != IMAGE_DOS_SIGNATURE");

	union nthdr_multiarch_hdr nthdr;
	if (!ReadProcessMemoryCheck(hProcess, lpBaseOfDll + dos.e_lfanew, &nthdr))
		errw(1, "ReadProcessMemory(nthdr)");

	if (nthdr.as_32.Signature != IMAGE_NT_SIGNATURE)
		errx(1, "%ls: invalid nthdr.Signature",
		     GetMappedFileNameWStatic(hProcess, lpBaseOfDll));

	SIZE_T size = sizeof(struct nthdrs) +
		      nthdr.as_32.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
	struct nthdrs *nthdrs = xmalloc(size);

	if (
	    nthdr.as_32.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC
#if defined(__x86_64__)
	    && nthdr.as_64.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
#endif
	   )
		errx(1, "%ls: invalid OptionalHeader.Magic",
		     GetMappedFileNameWStatic(hProcess, lpBaseOfDll));

	nthdrs->hProcess = hProcess;
	nthdrs->lpBaseOfDll = lpBaseOfDll;

	SIZE_T to_read = size - offsetof(struct nthdrs, hdr);
	SIZE_T count;
	if (!ReadProcessMemory(hProcess, lpBaseOfDll + dos.e_lfanew, &nthdrs->hdr,
			       to_read, &count) || count != to_read)
		errw(1, "ReadProcessMemory(nthdrs)");

	return nthdrs;
}

void free_nthdrs(struct nthdrs *nthdrs)
{
	free(nthdrs);
}

IMAGE_EXPORT_DIRECTORY get_export_dir(const struct nthdrs *nthdrs)
{
	IMAGE_DATA_DIRECTORY dir_ent_export =
		DISPATCH(data_directory, nthdrs, IMAGE_DIRECTORY_ENTRY_EXPORT);

	IMAGE_EXPORT_DIRECTORY export_dir;
	if (!ReadProcessMemoryCheck(nthdrs->hProcess,
				    nthdrs->lpBaseOfDll + dir_ent_export.VirtualAddress,
				    &export_dir))
		errw(1, "ReadProcessMemory(export_dir)");

	return export_dir;
}

IMAGE_DATA_DIRECTORY get_import_dir(const struct nthdrs *nthdrs)
{
	return DISPATCH(data_directory, nthdrs, IMAGE_DIRECTORY_ENTRY_IMPORT);
}

void for_each_import_descriptor(const struct nthdrs *nthdrs,
				void (*cb)(const struct nthdrs *nthdrs,
					   IMAGE_IMPORT_DESCRIPTOR *desc,
					   void *data),
				void *data)
{
	IMAGE_DATA_DIRECTORY dir_ent_import = get_import_dir(nthdrs);
	if (!dir_ent_import.Size)
		return;

	IMAGE_IMPORT_DESCRIPTOR *descriptors = xmalloc(dir_ent_import.Size);

	if (!ReadProcessMemory(nthdrs->hProcess,
			       nthdrs->lpBaseOfDll + dir_ent_import.VirtualAddress,
			       descriptors,
			       dir_ent_import.Size,
			       NULL))
		errw(1, "%s: ReadProcessMemory", __func__);

	size_t i = 0;
	while (memchr_inv(&descriptors[i], 0, sizeof(descriptors[i]))) {
		if (&descriptors[i] >= descriptors + dir_ent_import.Size / sizeof(*descriptors))
			errx(1, "%ls: Missing import descriptor table null terminator",
			     GetMappedFileNameWStatic(nthdrs->hProcess,
						      nthdrs->lpBaseOfDll));

		cb(nthdrs, &descriptors[i], data);
		i++;
	}

	free(descriptors);
}

void for_each_import_lookup_table_entry(const struct nthdrs *nthdrs,
					const IMAGE_IMPORT_DESCRIPTOR *desc,
					void (*cb)(const struct nthdrs *nthdrs,
						   const IMAGE_IMPORT_DESCRIPTOR *desc,
						   SIZE_T index,
						   uintptr_t value,
						   void *data),
					void *data)
{
	DISPATCH(for_each_import_lookup_table_entry, nthdrs, desc, cb, data);
}

void set_iat_entry(const struct nthdrs *nthdrs,
		   const IMAGE_IMPORT_DESCRIPTOR *descriptor, size_t index,
		   uintptr_t value)
{
	DISPATCH(set_iat_entry, nthdrs, descriptor, index, value);
}

/* vim: set ft=c: */
