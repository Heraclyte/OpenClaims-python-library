import re
import os

class PDFEngineError(Exception):
    pass

class PDFEngine:
    """
    Port of the Swift PDFEngine. Performs raw byte-level incremental updates 
    to append an Open Claims payload into a PDF without corrupting existing structures.
    """
    def __init__(self, input_path: str, output_path: str):
        self.input_path = os.path.expanduser(input_path)
        self.output_path = os.path.expanduser(output_path)

    def process(self, payload: str) -> None:
        # 1. File Duplication & In-Place Support
        if os.path.abspath(self.input_path) != os.path.abspath(self.output_path):
            if os.path.exists(self.output_path):
                os.remove(self.output_path)
            with open(self.input_path, 'rb') as f_src, open(self.output_path, 'wb') as f_dst:
                f_dst.write(f_src.read())
        
        # 2. Memory Ingestion
        with open(self.output_path, 'rb') as f:
            pdf_data = f.read()

        # 3. Reverse Scanning for PDF Markers
        eof_marker = b"%%EOF"
        startxref_marker = b"startxref"
        trailer_marker = b"trailer"

        eof_idx = pdf_data.rfind(eof_marker)
        if eof_idx == -1:
            raise PDFEngineError("Could not find %%EOF marker. Is this a valid PDF?")

        startxref_idx = pdf_data.rfind(startxref_marker, 0, eof_idx)
        if startxref_idx == -1:
            raise PDFEngineError("Could not find startxref keyword.")

        # Parse previous xref offset
        offset_data = pdf_data[startxref_idx + len(startxref_marker):eof_idx]
        offset_str = offset_data.decode('utf-8', errors='ignore').strip()
        try:
            previous_xref_offset = int(offset_str)
        except ValueError:
            raise PDFEngineError("Could not parse previous xref offset integer.")

        # 4. Extract Metadata from the Trailer
        trailer_idx = pdf_data.rfind(trailer_marker, 0, startxref_idx)
        if trailer_idx == -1:
            raise PDFEngineError("PDF uses a compressed XRef stream (PDF 1.5+). Only classic plain-text XRef tables are supported.")

        trailer_data = pdf_data[trailer_idx + len(trailer_marker):startxref_idx]
        trailer_str = trailer_data.decode('utf-8', errors='ignore')

        # Extract /Size
        size_match = re.search(r"/Size\s+(\d+)", trailer_str)
        if not size_match:
            raise PDFEngineError("Could not parse /Size from trailer.")
        extracted_size = int(size_match.group(1))

        # Extract /Root
        root_match = re.search(r"/Root\s+(\d+\s+\d+\s+R)", trailer_str)
        if not root_match:
            raise PDFEngineError("Could not parse /Root from trailer.")
        extracted_root = root_match.group(1)

        new_object_id = extracted_size

        # 5. Payload Injection Setup & Escaping
        injection_offset = len(pdf_data)

        # Escape backslashes and parentheses per PDF spec / Swift implementation
        escaped_payload = (
            payload
            .replace("\\", "\\\\")
            .replace("(", "\\(")
            .replace(")", "\\)")
        )

        new_object_string = (
            f"\n{new_object_id} 0 obj\n"
            f"<< /Type /Metadata /Subtype /OpenClaims /Payload ({escaped_payload}) >>\n"
            f"endobj\n"
        ).encode('utf-8')

        new_xref_offset = injection_offset + len(new_object_string)
        formatted_injection_offset = f"{injection_offset:010d}"

        # 6. Assemble Updated Trailer & Append
        new_xref_and_trailer = (
            f"xref\n"
            f"0 1\n"
            f"0000000000 65535 f \r\n"
            f"{new_object_id} 1\n"
            f"{formatted_injection_offset} 00000 n \r\n"
            f"trailer\n"
            f"<< /Size {new_object_id + 1} /Prev {previous_xref_offset} /Root {extracted_root} >>\n"
            f"startxref\n"
            f"{new_xref_offset}\n"
            f"%%EOF"
        ).encode('utf-8')

        final_data = pdf_data + new_object_string + new_xref_and_trailer

        with open(self.output_path, 'wb') as f:
            f.write(final_data)
