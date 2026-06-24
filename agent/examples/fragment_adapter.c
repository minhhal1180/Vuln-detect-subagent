/* Fragment that ABSTAINS on its own: the loop bound is visible, but the capacity of
 * `adapter` is declared in another file -> the model emits [MISSING]: capacity of `adapter`.
 * The Context_Retriever resolves it from agent/examples/repo and triggers re-analysis. */
static int dvb_usbv2_resume_common(struct dvb_usb_device *d)
{
	int ret = 0, i, active_fe;
	struct dvb_frontend *fe;

	for (i = 0; i < MAX_NO_OF_ADAPTER_PER_DEVICE; i++) {
		if (d->adapter[i].dvb_adap.priv && active_fe != -1) {
			fe = d->adapter[i].fe[active_fe];
			ret = dvb_frontend_resume(fe);
		}
	}
	return ret;
}
