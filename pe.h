#ifndef PE_H
#define PE_H

#include <windows.h>

union nthdr_multiarch_hdr {
	IMAGE_NT_HEADERS64 as_64;
	IMAGE_NT_HEADERS32 as_32;
};

struct nthdrs {
	HANDLE hProcess;
	void *lpBaseOfDll;
	union nthdr_multiarch_hdr hdr;
};

struct nthdrs *new_nthdrs(HANDLE hProcess, void *lpBaseOfDll);
void free_nthdrs(struct nthdrs *);

IMAGE_EXPORT_DIRECTORY get_export_dir(const struct nthdrs *);

IMAGE_DATA_DIRECTORY get_import_dir(const struct nthdrs *);


void for_each_import_descriptor(const struct nthdrs *nthdrs,
				void (*cb)(const struct nthdrs *nthdrs,
					   IMAGE_IMPORT_DESCRIPTOR *desc,
					   void *data),
				void *data);

void for_each_import_lookup_table_entry(const struct nthdrs *nthdrs,
					const IMAGE_IMPORT_DESCRIPTOR *desc,
					void (*cb)(const struct nthdrs *nthdrs,
						   const IMAGE_IMPORT_DESCRIPTOR *desc,
						   SIZE_T index,
						   uintptr_t value,
						   void *data),
					void *data);

void set_iat_entry(const struct nthdrs *nthdrs,
		   const IMAGE_IMPORT_DESCRIPTOR *descriptor, size_t index,
		   uintptr_t value);

#endif
