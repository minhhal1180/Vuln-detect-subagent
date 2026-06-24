/* The "rest of the repo" the Context_Retriever greps. The bug is only visible WITH this:
 * the loop runs i up to 7 (MAX-1) but the array holds only 4 -> out-of-bounds at i>=4. */
#ifndef ADAPTER_DEFS_H
#define ADAPTER_DEFS_H

#define MAX_NO_OF_ADAPTER_PER_DEVICE 8

struct dvb_usb_adapter {
	struct dvb_adapter dvb_adap;
	struct dvb_frontend *fe[2];
};

struct dvb_usb_device {
	struct dvb_usb_adapter adapter[4];   /* capacity = 4, but the loop goes to 7 */
};

#endif
