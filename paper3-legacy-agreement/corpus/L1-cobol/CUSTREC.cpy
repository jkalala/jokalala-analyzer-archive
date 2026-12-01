       01  CUST-IN-REC.
           05 CUST-ID          PIC 9(5).
           05 CUST-NAME        PIC X(10).
           05 CUST-INTERNAL    PIC X(4).
       01  CUST-OUT-REC.
           05 CUST-NAME        PIC X(12).
           05 CUST-ID          PIC 9(5).
           05 CUST-STATUS      PIC X(3) VALUE "NEW".
